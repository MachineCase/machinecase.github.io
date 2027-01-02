---
title: "Engenharia reversa de dart compile exe no macOS: levando o blutter a binários AOT standalone do Dart"
date: 2026-05-24 05:27:00 -0300
categories: [Análise de Malware, Pesquisa de Segurança]
tags: [macOS, Reverse Engineering]
description: "Um passo a passo pela engenharia reversa de binários AOT standalone do Dart no macOS com o blutter, do primeiro contato ao formato."
image: "/assets/images/posts/dart.png"
lang: pt
ref: dart-reverse-macos
permalink: /pt/posts/dart-reverse-macos/
---

## O problema

Você recebe um binário macOS suspeito que abre no Binary Ninja como milhares de funções anônimas sem símbolos, sem imports relevantes, sem strings legíveis e sem ponto de entrada óbvio; e, ao rodar `strings`, tudo o que aparece é libSystem, algumas chamadas pthread e o libc padrão, nada que explique o que o binário realmente faz. Aí você nota uma coisa:

```bash
$ strings ./binary | grep -i dart
kDartVmSnapshotData
kDartIsolateSnapshotData
Dart VM
DART_VM_OPTIONS
```

O que você encontrou é um executável Dart standalone produzido por `dart compile exe`: não um app Flutter nem um `libapp.so` de Android, mas um binário macOS autocontido que embute seu próprio runtime da VM Dart linkado estaticamente.

Em novembro de 2024, o Jamf Threat Labs documentou malware atribuído à Coreia do Norte (DPRK) construído com Flutter para macOS. O código malicioso estava escondido dentro de uma dylib Dart, invisível às ferramentas de análise padrão por design. Esse caso envolvia aplicações Flutter, em que o blutter funciona, mas este post cobre um caso diferente e mais opaco: executáveis standalone produzidos por `dart compile exe`, sem framework Flutter, sem bundle de app, sem dylib visível, apenas um único binário em que o código da aplicação está embutido como dados opacos dentro de um `LC_NOTE`, sem nenhum método público de análise para extraí-lo.

> **Escopo:** Toda a análise deste post foi realizada em binários AOT standalone do Dart 3.11.4 compilados para macOS ARM64. O método de extração e os patches do blutter são específicos desse formato. Aplicações Flutter em Android e iOS usam um layout diferente e já são suportadas pelo blutter upstream sem modificações.

É aqui que as ferramentas existentes param de funcionar, porque o blutter, a ferramenta de referência para engenharia reversa de AOT em Dart, suporta `libapp.so` do Android e `App.framework` do iOS, mas não tem suporte a este formato.

Este post documenta como fazer o blutter funcionar em binários AOT standalone do Dart no macOS, incluindo o formato do binário, o método de extração, os patches necessários e o fluxo completo de análise.

---

## O formato do binário

Quando você compila um programa Dart com `dart compile exe`, o resultado não é um executável convencional. É uma estrutura de dois níveis: um binário que carrega outro binário dentro de si como dados opacos.

O nível externo é o runtime da VM Dart, linkado estaticamente ao binário, e é ele que aparece quando você abre o arquivo no Binary Ninja: milhares de funções anônimas cobrindo toda a infraestrutura do runtime, incluindo o coletor de lixo, o escalonador de threads e o sistema de tipos. Por si só, esse código não faz nada de útil, porque sua única finalidade é carregar e executar o que está escondido dentro.

O nível interno é o seu app compilado, uma dylib ARM64 válida contendo código de máquina real, sem bytecode e sem interpretador, mas que, diferentemente de uma dylib normal, nunca passa pelo dyld, porque vive escondida dentro de um load command chamado `LC_NOTE`, com o nome `__dart_app_snap`.

`LC_NOTE` não é nem um segmento nem uma seção, mas um ponteiro nomeado para um blob arbitrário de bytes em algum lugar do arquivo, que o dyld lê, ignora e do qual segue adiante sem tomar nenhuma atitude. Só o runtime da VM Dart sabe buscar esse offset, extrair os bytes e carregá-los como um Mach-O na memória.

Você confirma isso com um único comando:

```bash
otool -l ./binary | grep -A5 "__dart_app_snap"
```

```
data_owner __dart_app_snap
    offset 4571136
      size 932512
```

Dois campos, um offset e um tamanho, e é tudo o que a VM Dart precisa para localizar e carregar seu app em runtime.

É por isso que o Binary Ninja não vê o código do seu app: o BN interpreta os load commands `LC_SEGMENT_64` do binário externo e mapeia apenas os segmentos do runtime da VM, e, como o `LC_NOTE` não carrega semântica de mapeamento de memória, o BN não tem como saber que, dentro daqueles 932512 bytes, existe uma dylib ARM64 completa contendo seu código compilado.

O código do seu app está lá, mas invisível para qualquer ferramenta que analise o binário pela estrutura Mach-O convencional.

![Mach-O interno aberto no Binary Ninja](/assets/images/dart-re/bn-inner.png)
*O Mach-O interno aberto no Binary Ninja antes da importação de símbolos; todas as funções anônimas*

---

## A extração

Agora que você entende o formato, o caminho é direto: o Mach-O interno está no arquivo e você só precisa saber onde ele começa e qual é o seu tamanho.

O `otool -l` já deu essa informação:

```bash
otool -l ./binary | grep -A5 "__dart_app_snap"
```

```
data_owner __dart_app_snap
    offset 4571136
      size 932512
```

Três linhas de Python extraem o Mach-O interno:

```python
with open('./binary', 'rb') as f:
    f.seek(4571136)
    data = f.read(932512)

with open('./inner.macho', 'wb') as f:
    f.write(data)
```

Confirme que é um Mach-O válido:

```bash
file ./inner.macho
# Mach-O 64-bit dynamically linked shared library arm64
```

É uma dylib ARM64 legítima com símbolos exportados:

```bash
nm ./inner.macho | grep kDart
# _kDartVmSnapshotInstructions
# _kDartVmSnapshotData
# _kDartIsolateSnapshotInstructions
# _kDartIsolateSnapshotData
```

Esses quatro símbolos são o que o blutter precisa para localizar o código do app dentro do snapshot. Eles apontam para as quatro seções fundamentais do snapshot AOT do Dart:

- `_kDartVmSnapshotInstructions`: código compilado do runtime da VM
- `_kDartVmSnapshotData`: dados do runtime da VM
- `_kDartIsolateSnapshotInstructions`: **o código do seu app**: é aqui que `main()` vive
- `_kDartIsolateSnapshotData`: object pool: strings, constantes, referências

Agora você tem o Mach-O interno em mãos, mas o próximo problema é que o blutter não aceita esse formato diretamente.

---

## O wrapper ELF

O blutter foi criado para analisar dois formatos: `libapp.so` do Android, um ELF ARM64, e `App.framework/App` do iOS, uma dylib Flutter Mach-O ARM64. O Mach-O interno que você extraiu é tecnicamente parecido com o formato do iOS, mas o blutter não suporta binários standalone de `dart compile exe`. Ao tentar rodá-lo diretamente, o erro é claro:

```bash
python3 blutter.py ./inner.macho ./out --dart-version 3.11.4_ios_arm64
# Cannot find libapp file
```

O problema é estrutural: o blutter para iOS espera um `App.framework/App` em uma estrutura de diretório específica; para Android, espera um `libapp.so`; e nenhum dos dois caminhos aceita um Mach-O standalone extraído de um `LC_NOTE`.

A solução é dar ao blutter exatamente o que ele espera, em vez de reescrevê-lo, o que significa produzir um ELF ARM64 com os quatro símbolos do snapshot no lugar certo.

**Por que ELF e não Mach-O**

O blutter tem um parser ELF completo e funcional, enquanto o parser Mach-O tem bugs no Dart 3.11.x que você vai encontrar na seção de patches; por isso, a abordagem mais limpa é alimentar o blutter com um ELF e usar o caminho que funciona, em vez de tentar consertar o que está quebrado.

**A restrição do blutter**

O blutter acessa os dados do snapshot assim:

```c
vm_snapshot_instructions = elf_base_ptr + symbol_value;
```

Ele soma o ponteiro base do arquivo mapeado ao valor do símbolo. Para isso funcionar, o valor do símbolo precisa ser um offset de arquivo, não um endereço virtual. Isso vale quando o segmento LOAD do ELF tem `p_vaddr=0` e `p_offset=0`, que é o padrão no `libapp.so` do Android.

**A estrutura do ELF sintético**

O ELF que você vai criar tem um layout simples:

```
0x0000: ELF header (64 bytes)
0x0040: LOAD program header (56 bytes)
0x1000: inner Mach-O data
  ... : .dynsym (dynamic symbol table)
  ... : .dynstr (symbol name strings)
  ... : .shstrtab (section name strings)
  ... : section headers
```

O segmento LOAD cobre o arquivo inteiro com `p_vaddr=0` e `p_offset=0`. Os quatro símbolos do snapshot apontam para offsets de arquivo dentro do Mach-O interno, calculados como `macho_vaddr + 0x1000`, em que `0x1000` é o padding antes dos dados.

O script `extract_snapshot.py` no repositório faz tudo isso automaticamente: lê o binário externo, extrai o Mach-O interno, lê os símbolos via `nm` e constrói o ELF sintético com os offsets corretos:

```bash
python3 extract_snapshot.py ./binary /tmp/analysis/
# [+] Inner Mach-O: Mach-O 64-bit dynamically linked shared library arm64
# [+] Symbols found: 4/4
# [+] ELF wrapper: /tmp/analysis/dart_snapshot.so
```

Com o ELF em mãos, o blutter tem o que precisa, embora ainda exija patches para suportar o Dart 3.11.x e o alvo `macos_arm64`.

---

## Patches no blutter

A versão atual do blutter suporta Dart até 3.11.1 para Android e iOS. Para analisar um binário Dart 3.11.4 compilado para macOS, é preciso aplicar quatro patches em arquivos diferentes do código.

Antes de aplicar qualquer patch, confirme a versão do Dart no binário:

```bash
strings ./binary | grep -E "[0-9]+\.[0-9]+\.[0-9]+ \(stable\)"
# 3.11.4 (stable) (Tue Mar 24 01:02:20 2026 -0700) on "macos_arm64"
```

Anote a versão: você vai precisar dela no comando do blutter.

**Patch 1: scripts/CMakeLists.txt**

O blutter só aceita `android` ou `ios` como `TARGET_OS`. Quando você passa `macos_arm64`, o CMake falha na hora:

```
FATAL_ERROR "Only android or ios platform"
```

O Dart no macOS usa `DART_TARGET_OS_MACOS` sem o sufixo `_IOS`. Se você usar o alvo `ios`, o blutter compila com `DART_TARGET_OS_MACOS_IOS`, e o snapshot rejeita, porque foi compilado para `macos`, não para `ios`:

```
Snapshot not compatible: snapshot requires 'macos' but VM has 'ios'
```

O patch adiciona `macos` como um alvo válido com os defines corretos:

```cmake
elseif(${TARGET_OS} STREQUAL "macos")
    set(target_os "DART_TARGET_OS_MACOS")
```

**Patch 2: dartvm_fetch_build.py**

O blutter assume que `macos` usa ponteiros comprimidos, assim como o Android. Mas o Dart standalone no macOS usa `no-compressed-pointers`. O snapshot rejeita:

```
Snapshot not compatible: snapshot requires 'no-compressed-pointers'
but VM has 'compressed-pointers'
```

O patch corrige o padrão para macOS:

```python
self.has_compressed_ptrs = os_name not in ('ios', 'macos')
```

> **Nota:** O comportamento `no-compressed-pointers` é específico dos binários standalone de `dart compile exe` no macOS. Aplicações Flutter compiladas para Android usam ponteiros comprimidos por padrão. Este patch não deve afetar builds Android ou iOS.

**Patch 3: blutter/src/ElfHelper.cpp**

Dois bugs neste arquivo.

*Bug 3a*: o include de `mach_o.h` estava comentado, com a nota "versão antiga do dart não tem mach_o.h". No Dart 3.11.x, o cabeçalho existe em `packages/include/dartvm3.11.4/platform/mach_o.h`. Sem esse include, o código de parsing Mach-O não compila:

```cpp
// before
//#include <platform/mach_o.h>

// after
#include <platform/mach_o.h>
```

*Bug 3b*: o case `MH_MAGIC_64` no switch do parser Mach-O tinha um `return` inválido: retornava um bool de uma função que retorna `LibAppInfo`. Era um artefato de merge de um PR anterior. A correção é simples:

```cpp
// before
case dart::mach_o::MH_MAGIC_64:
    return size >= sizeof(mach_o::mach_header_64);

// after
case dart::mach_o::MH_MAGIC_64:
    break;
```

*Bug 3c*: o ELF sintético está sendo passado para um build compilado com `DART_TARGET_OS_MACOS`. O código sempre tomava o caminho Mach-O. O patch detecta o magic do ELF antes de tentar interpretá-lo como Mach-O:

```cpp
if (memcmp(elf, "\x7f" "ELF", 4) == 0) {
    return findSnapshots(elf);
}
// continues with Mach-O path
```

**Patch 4: blutter/src/Disassembler_arm64.h**

`CSREG_DART_HEAP` estava dentro de um bloco `#ifdef DART_COMPRESSED_POINTERS`. O binário macOS usa `no-compressed-pointers`, então `DART_COMPRESSED_POINTERS` não é definido, mas o registro `HEAP_BITS` existe no ARM64 de qualquer forma. O código que usa `CSREG_DART_HEAP` fora do ifdef causava erro de compilação:

```
error: use of undeclared identifier 'CSREG_DART_HEAP'
```

A correção move a declaração para fora do ifdef:

```cpp
// before
#if defined(DART_COMPRESSED_POINTERS)
constexpr arm64_reg CSREG_DART_HEAP = ToCapstoneReg(dart::HEAP_BITS);
#endif

// after
constexpr arm64_reg CSREG_DART_HEAP = ToCapstoneReg(dart::HEAP_BITS);
```

**Aplicando os patches**

Todos os patches estão no repositório como um único diff:

```bash
cd /path/to/blutter
git apply /path/to/blutter-macos/patches/macos_standalone_aot.patch
```

Depois de aplicar, rode o blutter com o ELF sintético:

```bash
python3 blutter.py \
    /tmp/analysis/dart_snapshot.so \
    /tmp/analysis/blutter_out \
    --dart-version 3.11.4_macos_arm64
```

Se tudo correr bem:

```
libapp is loaded at 0x104718000
Dart heap at 0x0
Analyzing the application
Dumping Object Pool
Generating application assemblies
Generating Frida script
```

---

## Executando

Depois que o blutter termina, o diretório de saída tem esta estrutura:

```
blutter_out/
├── asm/
│   └── file:/path/to/main.dart    ← your app's code with real names
├── blutter_frida.js               ← Frida hooks for all recovered functions
├── ida_script/
│   └── addNames.py                ← imports symbols into IDA or Binary Ninja
├── objs.txt                       ← list of recovered Dart objects
└── pp.txt                         ← complete object pool dump
```

**asm/: o código recuperado**

Esta é a saída mais importante, porque o blutter gerou pseudocódigo de alto nível para cada função do seu app, com nomes de classes e métodos recuperados do snapshot; assim, em vez de ver apenas `sub_xxxxxxxx`, você agora vê:

```dart
// ** addr: 0x4c7a8, size: 0x140
static void main() {
    // 0x4c7a8: EnterFrame
    //     stp fp, lr, [SP, #-0x10]!
    // [pp+0x1750] " é par"
    // [pp+0x1758] " é impar"
    // r0 = printToConsole()
}
```

O endereço `0x4c7a8` é relativo ao início de `IsolateSnapshotInstructions`. Para converter para o offset real no Mach-O interno:

```python
inner_macho_offset = blutter_addr - FILE_DATA_OFFSET  # 0x4c7a8 - 0x1000
```

**pp.txt: o object pool**

O object pool contém todas as constantes do programa, incluindo strings, números e referências de classe, e é a primeira coisa a ler em uma análise de malware, porque revela IOCs sem precisar entender o assembly:

```bash
grep "String:" blutter_out/pp.txt | grep -v "dart:"
```

Aqui está um trecho real do `pp.txt` do binário analisado neste post, mostrando como as strings do app aparecem junto com constantes da stdlib do Dart:

```
[pp+0x1748] String: "function result"
[pp+0x1750] String: " é par"
[pp+0x1758] String: " é impar"
[pp+0x1760] String: ": "
[pp+0x1768] String: " ("
[pp+0x1770] String: ")"
```

As strings em `pp+0x1750` e `pp+0x1758` são as strings do próprio app, reconhecíveis porque estão cercadas por constantes genéricas do runtime. Quaisquer URLs de C2, caminhos de LaunchAgent ou chaves hardcoded que existam no código Dart vão aparecer aqui em texto claro, ao lado de ruído semelhante da stdlib.

**blutter_frida.js: análise dinâmica**

O blutter gera um script Frida com hooks em todas as funções recuperadas, com os endereços já calculados:

```javascript
Interceptor.attach(base.add(0x4b7a8), {
    onEnter(args) {
        console.log("main() called");
    }
});
```

Para usar:

```bash
frida -f ./binary --no-pause -l blutter_out/blutter_frida.js
```

**Importando símbolos no Binary Ninja**

Abra o Mach-O interno diretamente no Binary Ninja, em vez do binário externo:

```
File → Open → /tmp/analysis/inner.macho
```

No console Python do BN, execute o script de importação:

```python
exec(open('/path/to/blutter-macos/scripts/import_symbols_bn.py').read())
# [+] Functions added: 312
# [+] Symbols named:   287
# [✓] Done
```

Você agora pode navegar até `main()` pelo nome, ver referências cruzadas e analisar o fluxo de controle com contexto completo.

![1558 símbolos Dart recuperados e importados no Binary Ninja](/assets/images/dart-re/bn-symbols.png)
*1558 símbolos Dart recuperados pelo blutter, dart_isolate, dart_typed_data e todas as funções da stdlib nomeadas*

![main() descompilado no Binary Ninja com os nomes completos dos símbolos Dart](/assets/images/dart-re/bn-pseudoc.png)
*main() descompilado, com dart_internal_::printToConsole e dart_core_StringBase::_interpolate visíveis*

---

## Caça e triagem

Identificar binários de `dart compile exe` em campo exige indicadores diferentes dos usados para aplicações Flutter, porque os dois formatos têm uma estrutura Mach-O fundamentalmente diferente.

**Indicadores estáticos**

O indicador mais confiável é o load command `LC_NOTE` com o nome `__dart_app_snap`, que, ao contrário de strings que podem variar entre versões do Dart, é hardcoded na VM Dart e não muda entre releases; por isso, qualquer ferramenta que interprete load commands Mach-O vai encontrá-lo:

```bash
otool -l ./binary | grep "__dart_app_snap"
```

Os quatro símbolos do snapshot exportados pelo binário externo servem como indicador secundário, e um binário de `dart compile exe` sempre exporta os quatro, enquanto uma aplicação Flutter para macOS não exporta nenhum pelo binário externo, porque eles vivem dentro do `App.framework`:

```bash
nm ./binary | grep -E "kDartVmSnapshot|kDartIsolateSnapshot"
```

**Diferenciando de Flutter**

A verificação estrutural mais rápida é a presença ou ausência de dependência do framework Flutter, porque binários de `dart compile exe` não têm referência ao FlutterMacOS.framework, enquanto apps Flutter para macOS sempre têm:

```bash
# dart compile exe — no Flutter framework dependency
otool -L ./binary | grep -i flutter
# returns empty

# Flutter macOS app — references FlutterMacOS.framework
otool -L ./app | grep -i flutter
# /path/to/FlutterMacOS.framework/Versions/A/FlutterMacOS
```

Se o `otool -L` não retornar nenhuma referência ao Flutter e os quatro símbolos do snapshot estiverem presentes, o binário é um executável standalone de `dart compile exe`.

**Fluxo de triagem**

Uma vez identificado um candidato, o dump do object pool produzido pelo blutter é suficiente para uma primeira triagem, sem exigir análise completa do assembly, porque rodar `extract_snapshot.py` seguido de um grep nas entradas de string do `pp.txt` expõe as strings do próprio app diretamente a partir do Mach-O interno:

```bash
python3 extract_snapshot.py ./binary /tmp/analysis/
grep "String:" /tmp/analysis/blutter_out/pp.txt | grep -v "dart:"
```

URLs de C2, caminhos de sistema de arquivos e valores hardcoded vão aparecer aqui em texto claro, e, como se trata de análise puramente estática do Mach-O interno, ela não é afetada por técnicas anti-sandbox que suprimem comportamento dinâmico; por isso, a análise completa do blutter e a revisão do assembly ficam reservadas para amostras em que a triagem do object pool revela conteúdo suspeito ou em que a análise comportamental em sandbox é inconclusiva.

---

## Conclusão

Antes deste trabalho, binários de `dart compile exe` no macOS representavam um ponto cego: o código do app fica escondido dentro de um `LC_NOTE` como dados opacos que nenhuma ferramenta de análise convencional consegue ver, e o blutter, a única ferramenta capaz de recuperar símbolos de um snapshot Dart, não tinha suporte a esse formato.

Este post documenta o primeiro método público para análise completa de binários `dart compile exe` no macOS, incluindo:

- Extração do Mach-O interno a partir do `LC_NOTE`
- Construção de um ELF sintético para alimentar o blutter
- Quatro patches de compatibilidade para Dart 3.11.x e o alvo `macos_arm64`
- Importação de símbolos no Binary Ninja para análise completa

O repositório `blutter-macos` contém todos os scripts e patches necessários para reproduzir o método em qualquer binário de `dart compile exe`.

Durante a análise do formato, um efeito colateral ficou evidente: o mecanismo que o Dart usa para carregar o Mach-O interno é funcionalmente equivalente a uma técnica de evasão não documentada. A combinação de LC_NOTE como contêiner opaco, MAP_JIT para execução sem dyld e syscall direta no payload produz um artefato em que a fase de carregamento de código é invisível à análise estática e à enumeração de módulos em runtime. As implicações completas para detecção e resposta a incidentes serão exploradas no segundo post.

Essa combinação, **LC_NOTE Reflective Execution (LRE)**, não está documentada em nenhum artigo ou ferramenta público e é candidata à primeira sub-técnica de macOS do T1620 no MITRE ATT&CK.

O segundo post desta série explorará o LRE em profundidade, cobrindo o PoC completo, a comparação com técnicas existentes e as implicações para detecção e resposta a incidentes.

---

## Recursos

- Repositório: [github.com/MachineCase/blutter-macos](https://github.com/MachineCase/blutter-macos)
- blutter original: [github.com/worawit/blutter](https://github.com/worawit/blutter)
- MITRE ATT&CK T1620: [attack.mitre.org/techniques/T1620](https://attack.mitre.org/techniques/T1620)
- Série de RE de Flutter do Ping: [blog.tst.sh/reverse-engineering-flutter-apps-part-1](https://blog.tst.sh/reverse-engineering-flutter-apps-part-1/)
- Patrick Wardle: carregamento reflexivo de código no macOS: [objective-see.org/blog/blog_0x7C.html](https://objective-see.org/blog/blog_0x7C.html)
- Jamf Threat Labs: atores APT embutem malware em aplicações Flutter do macOS: [jamf.com/blog/jamf-threat-labs-apt-actors-embed-malware-within-macos-flutter-applications](https://www.jamf.com/blog/jamf-threat-labs-apt-actors-embed-malware-within-macos-flutter-applications/)
