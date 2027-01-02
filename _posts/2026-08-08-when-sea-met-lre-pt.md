---
title: "Quando o SEA encontrou o LRE: o que o código oculto do Dart me ensinou sobre evasão de defesa no macOS"
date: 2026-08-08 05:27:00 -0300
categories: [Análise de Malware, Pesquisa de Segurança]
tags: [macOS, Reverse Engineering, Defense Evasion]
description: "O encontro entre o Node.js SEA e o LC_NOTE do Dart, e o que ele ensina sobre evasão de defesa no macOS."
image: "/assets/images/posts/lre.jpg"
lang: pt
ref: when-sea-met-lre
permalink: /pt/posts/when-sea-met-lre/
---

Em maio, publiquei dois artigos que pareciam não ter relação: o primeiro era sobre [Node.js Single Executable Applications](/pt/posts/sea-node-defenseEvasion/), sobre como atacantes embutem JavaScript em binários autocontidos que escapam de scanners estáticos, e o segundo era sobre [engenharia reversa de binários AOT do Dart](/pt/posts/dart-reverse-macos/) no macOS, em que tropecei em uma descoberta: **o compilador do Dart esconde o código compilado da aplicação dentro de um load command do Mach-O chamado `LC_NOTE`**. Dois meses depois, conectei os pontos e cheguei a esta síntese.

---

## Tese: o SEA e suas impressões digitais que não podem ser apagadas

Um binário Node.js SEA carrega o runtime Node.js inteiro, V8, libuv, o event loop, comprimido em um único executável, e atacantes gostam dele porque entrega JavaScript sem exigir Node.js no alvo, mas todo binário SEA carrega artefatos imutáveis que nenhuma quantidade de ofuscação consegue remover:

| Artefato | Localização | Detectável? |
|----------|-------------|-------------|
| seção `NODE_SEA_BLOB` | Mach-O / PE / ELF | SIM `strings` |
| segmento `__NODE_SEA` | somente Mach-O | SIM `otool -l` |
| magic `20 DA 43 01` | primeiros 4 bytes do blob | SIM YARA |
| tamanho do binário 50-100MB | tamanho do arquivo | SIM `ls -lh` |

Construí um SEA Analyzer para Binary Ninja e documentei a superfície imutável, mas, quanto mais estudava o SEA, mais uma coisa me incomodava: a seção `NODE_SEA_BLOB` é o que faz a técnica funcionar e também o que a torna detectável, porque o wrapper que protege o payload é o mesmo wrapper que o denuncia, e essa contradição interna é o motor de tudo o que vem a seguir.

---

## Antítese: LC_NOTE, o contêiner oculto

Enquanto construía o `blutter-macos`, meu fork da ferramenta de engenharia reversa de Dart, notei algo na estrutura Mach-O:

```
$ otool -l hello | grep -A5 LC_NOTE
      cmd LC_NOTE
  cmdsize 40
data_owner __dart_app_snap
    offset 4571136
      size 932512
```

O runtime do Dart armazena **911KB de código compilado da aplicação** dentro de um `LC_NOTE`, um load command sem semântica de mapeamento de memória que ferramentas de análise padrão pulam e que o `strings` não enumera. Batizei esse padrão de **LC_NOTE Reflective Execution (LRE)**, uma instância autocontida do MITRE ATT&CK T1620 (Reflective Code Loading) no macOS.

Onde o SEA embrulha o payload em uma seção nomeada que grita "olhe para mim", o LC_NOTE o esconde em um contêiner que não tem nome: sem `NODE_SEA_BLOB`, sem magic bytes, sem arquivo de 80MB, apenas dados arbitrários em um load command opaco. Essa é a negação: o wrapper não denuncia o payload porque não existe wrapper, existe apenas o próprio formato Mach-O.

---

## Síntese: quatro maneiras de carregar um payload

Agora tenho **quatro binários** que carregam o mesmo payload lógico, executar código e imprimir uma mensagem, usando quatro contêineres diferentes.

### 1. SEA (Node.js)

```
$ node --experimental-sea-config sea-config.json
$ cp $(which node) sea-loader
$ npx postject sea-loader NODE_SEA_BLOB sea-prep.blob
$ ./sea-loader
PAYLOAD EXECUTED VIA SEA
```

**Binário:** 50MB, com seção `NODE_SEA_BLOB`, segmento `__NODE_SEA`, magic `20 DA 43 01`, instantaneamente classificável como SEA.

### 2. LRE Pure (shellcode ARM64 no LC_NOTE)

```
$ cc -o lre_pure stub.c -Wl,-headerpad,0x80
$ python3 lc_note_inject.py lre_pure payload.bin lre_final
$ ./lre_final
LRE OK!
```

**Binário:** 33KB, sem seções nomeadas, sem magic bytes, 17 imports (todos libSystem padrão). Em runtime, ele lê o próprio binário, extrai shellcode ARM64 bruto do `LC_NOTE` (`cmd = 0x31`, `data_owner = "lre..payload...."`), mapeia com `mmap(RW)`, faz a transição para `mprotect(RX)` e salta, com **nenhum dlopen, nenhum /tmp, nenhum entitlement, nenhuma etapa de decodificação**, um mecanismo idêntico ao `dartaotruntime` do Dart.

### 3. LRE+JS (QuickJS + JavaScript no LC_NOTE)

Como no Dart, o motor JS vive em `__TEXT` e apenas o payload vive no LC_NOTE.

```
$ cc -o lre_js stub.c quickjs.o dtoa.o libregexp.o libunicode.o cutils.o
$ python3 lc_note_inject.py lre_js payload.js lre_final
$ ./lre_final
PAYLOAD FROM LC_NOTE via LRE+JS
```

**Binário:** 932KB, com o QuickJS linkado estaticamente no stub e o payload JavaScript carregado no LC_NOTE. Em runtime, ele lê o próprio binário, extrai o JS do `LC_NOTE` (`cmd = 0x31`) e o avalia via QuickJS, no mesmo PID, sem `dlopen`, sem `/tmp` e sem processo filho, estruturalmente idêntico à forma como o Dart carrega seu snapshot AOT a partir do LC_NOTE.

### 4. Capability Cloaking (runtime + payload no LC_NOTE)

O PoC LRE+JS ainda tem o QuickJS em `__TEXT`, e um defensor consegue ver o motor, então o ponto final lógico é mover o próprio runtime para dentro do LC_NOTE.

```
$ cc -o lre_cloak stub.c -Wl,-headerpad,0x80
$ python3 lc_note_inject.py lre_cloak bundle+js.blob lre_final
$ ./lre_final
CAPABILITY CLOAKING: RUNTIME IN LC_NOTE
```

**Binário:** 1.1MB, dividido entre um stub de 34KB, cujo segmento `__TEXT` tem apenas 16KB, sendo o restante o cabeçalho Mach-O e o `__LINKEDIT`, e um LC_NOTE de 1MB, onde o LC_NOTE carrega um bundle Mach-O do QuickJS mais o payload JavaScript. Em runtime, o stub extrai o bundle, carrega tudo na memória, resolve seus imports e chama o código a partir dele, enquanto o segmento `__TEXT` contém apenas um parser de Mach-O: zero símbolos do QuickJS, zero strings do QuickJS, zero strings do payload no stub, de modo que o binário em disco não revela do que é capaz.

*(O loader é totalmente nativo: mapeamento contíguo de segmentos, parsing de chained fixups e resolução de imports baseada em dlsym, sem NSModule. Detalhes na seção "O loader" abaixo.)*

---

## Comparação

```
                   SEA            LRE Pure      LRE+JS         Cap. Cloaking
                   (Node.js)      (ARM64)       (QuickJS)      (bundle)
─────────────────────────────────────────────────────────────────────────────
Tamanho:           50MB           33KB          932KB          1.1MB
Payload:           JavaScript     ARM64 ASM     JavaScript     JavaScript
Runtime:           V8 em __TEXT   nenhum        QuickJS __TEXT QuickJS LC_NOTE
Contêiner:         NODE_SEA_BLOB  LC_NOTE 0x31  LC_NOTE 0x31   LC_NOTE 0x31
Nome da seção:     fixo           nenhum        nenhum         nenhum
Magic bytes:       20 DA 43 01    nenhum        nenhum         nenhum
Segmento nomeado:  __NODE_SEA     nenhum        nenhum         nenhum
Entitlements:      nenhum         nenhum        nenhum         nenhum
dlopen:            não            não           não            não
Execução:          mesmo PID      mesmo PID     mesmo PID      mesmo PID
Mecanismo:         V8 interpreta  mmap+mprotect eval QuickJS   carga em RAM
YARA por string:   SIM            NÃO           NÃO            NÃO ¹
```

---

*¹ "Por string" significa regras ancoradas em bytes fixos como `NODE_SEA_BLOB`, o magic `20 DA 43 01` ou uma seção nomeada, enquanto regras estruturais, como um payload grande em `LC_NOTE` com um `data_owner` que não é da Apple ou uma razão anômala entre `__TEXT` e o tamanho do arquivo, *pegam* as variantes de LRE. Veja Orientações de detecção.*

### "O LRE+JS não é só um SEA menor?"

Um leitor cético poderia objetar neste ponto que o LRE+JS tem um motor JavaScript em `__TEXT`, um payload em um contêiner e executa inline, exatamente como o SEA, com a única diferença visível sendo 50MB contra 932KB; então o tamanho seria a única diferença? É uma pergunta justa, e a resposta é não, porque a diferença não é quantitativa, mas qualitativa, e não tem a ver com o quão grande é o wrapper, mas com se o wrapper tem um nome.

O contêiner do SEA é `NODE_SEA_BLOB`, um nome que é fixo pelo runtime do Node.js e que um atacante não pode mudar, então um defensor pode escrever uma regra YARA ancorada nesse nome e pegar todo binário SEA já produzido: o nome é a vulnerabilidade. O LRE+JS não tem wrapper nomeado, já que o payload vive em `LC_NOTE` com um `data_owner` escolhido pelo atacante, um nome que pode ser aleatório a cada build, e nenhuma regra YARA pode ancorar em um nome que muda toda vez, então o atacante decide sobre o que o defensor consegue criar assinatura. Essa é a assimetria fundamental: o SEA dá ao defensor uma string fixa, o LRE dá ao atacante a escolha do que expor; um é uma impressão digital e o outro é uma folha em branco, e a diferença de tamanho é um sintoma enquanto a diferença de nomenclatura é a causa.

*(Uma segunda objeção: o motor QuickJS ainda deixa strings no binário, "EvalError", "Array", "function", e um defensor poderia criar assinaturas com base nelas. E é verdade que essas são strings genéricas de runtime JavaScript que aparecem em todo motor JS, benigno ou malicioso, então crie uma assinatura em "EvalError" e você vai sinalizar apps Electron, VS Code e metade do software de produtividade do macOS, tornando a razão sinal-ruído inútil como regra de detecção.)*

---

### Capability Cloaking: escondendo o próprio runtime

Responder à objeção sobre strings aponta para uma pergunta mais profunda: o PoC LRE+JS ainda tem o QuickJS linkado em `__TEXT`, o que significa que o binário revela sua capacidade antes mesmo de rodar, porque um defensor que olha a tabela de imports e as strings estáticas consegue inferir que este programa embute um motor JavaScript. E se movêssemos o próprio runtime para dentro do LC_NOTE?

Um motor JavaScript, ou qualquer runtime de linguagem, é inerentemente ruidoso, carregando milhares de símbolos, strings de mensagens de erro, tabelas de parsing e funções de biblioteca padrão, e linkando contra `libc` para alocação de memória, threads e I/O. Então, quando você linka o QuickJS estaticamente em `__TEXT`, mistura esse ruído à identidade permanente do binário, e o executável resultante é arquiteturalmente "sujo": visível, estática e irreversivelmente um programa JavaScript. Agora considere a alternativa: o LC_NOTE contém não apenas o script, mas o runtime QuickJS inteiro, compilado como código independente de posição com seus imports resolvidos em tempo de carga, e o segmento `__TEXT` encolhe para uma única função, um parser de Mach-O que lê o próprio binário, mapeia memória e salta, sem saber nada de JavaScript, sem opinião sobre o que carrega, uma folha em branco.

Chamo isso de **Capability Cloaking**: o binário em disco não revela nenhuma capacidade, é um stub de bootstrap genérico, e o que ele faz, executar JavaScript, rodar shellcode, hospedar um reverse shell, é determinado inteiramente pelo blob opaco em seu LC_NOTE, decodificado e montado em runtime. As implicações para detecção são severas: uma regra YARA para "motor JavaScript" pega o LRE+JS, onde o QuickJS está linkado em `__TEXT`, mas deixa passar o Capability Cloaking, onde o QuickJS é um blob no LC_NOTE, e a versão limpa pode trocar seu payload entre execuções, rodando JavaScript hoje e Lua amanhã, enquanto o stub nunca muda e a capacidade fica invisível até o momento da execução.

---

## O loader: chained fixups e mapeamento contíguo

O binário de Capability Cloaking usa um loader Mach-O customizado que opera inteiramente na memória; aqui está o que ele faz e por que isso importa.

### De NSModule para o loader nativo

A primeira versão do PoC de Capability Cloaking usava `NSCreateObjectFileImageFromMemory` e `NSLinkModule`, APIs do macOS depreciadas da era do 10.5 que funcionavam, mas um loader de qualidade de produção não deve depender de chamadas de sistema depreciadas, então o loader nativo as substitui por três peças.

**1. Mapeamento contíguo de segmentos.** O dyld mapeia todos os segmentos de uma dylib em uma única alocação contígua, preservando o layout de VM, e o loader nativo faz o mesmo: varre todos os comandos `LC_SEGMENT_64`, calcula o tamanho total de VM, faz `mmap` de um bloco, copia os dados dos segmentos e aplica as proteções `mprotect` por segmento, sem alocações fragmentadas e sem incompatibilidades de endereço.

**2. Parser de chained fixups.** Binários Mach-O modernos (macOS 13+) usam `LC_DYLD_CHAINED_FIXUPS` em vez dos opcodes legados de bind e rebase do `LC_DYLD_INFO`, e no formato de chained fixups cada página do segmento `__DATA` contém uma lista ligada de entradas de fixup, em que cada entrada é uma palavra de 64 bits que codifica se é um rebase (ajuste de ponteiro interno) ou um bind (resolução de símbolo externo), o offset do alvo ou o ordinal do símbolo, e um ponteiro para a próxima entrada da cadeia; o parser percorre essas cadeias página por página, aplicando rebases e resolvendo imports.

**3. Parsing da tabela de imports.** O cabeçalho de chained fixups aponta para uma tabela de símbolos compacta, em que cada entrada de import empacota um ordinal de biblioteca, uma flag de weak import e um offset de nome em uma palavra de 32 bits, e os nomes dos símbolos ficam armazenados em um pool contíguo com um byte delimitador inicial; o parser extrai 143 imports do bundle QuickJS e os passa ao resolvedor de símbolos.

O resultado: `NSCreateObjectFileImageFromMemory` e `NSLinkModule` sumiram da tabela de imports, e o loader é C99 puro e ARM64, operando sobre bytes Mach-O brutos.

### A última dependência do dyld

O loader nativo usa `dlsym(RTLD_DEFAULT, name)` para resolução de símbolos externos, a única dependência restante do dyld, e substituí-la exige percorrer diretamente a trie de exports do shared cache do dyld, uma árvore de prefixos que mapeia nomes de símbolos para endereços em todas as bibliotecas do sistema. A trie de exports é parseável em teoria, mas, na prática, as subimagens dentro do shared cache armazenam seus offsets de trie relativos à base do cache, que é acessível via `_dyld_get_shared_cache_range`, embora o formato do cabeçalho do cache não seja documentado, e resolver isso é a próxima fase da pesquisa.

---

## Como `mmap` + `mprotect` funciona sem entitlements

A descoberta técnica mais importante desta pesquisa é que o Apple Silicon impõe W^X, ou seja, você não pode ter uma página que seja ao mesmo tempo gravável e executável, mas **você PODE fazer a transição de gravável para executável**.

```c
void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
memcpy(p, code, size);
mprotect(p, size, PROT_READ | PROT_EXEC);   // succeeds, no entitlement needed
((void(*)(void))p)();                         // executes
```

Isso funciona no macOS 26 (Darwin 25.5.0), eu verifiquei, e o runtime do Dart usa exatamente o mesmo mecanismo: mapear como gravável, copiar do LC_NOTE, tornar executável, saltar, com zero entitlements. **`MAP_JIT` e `com.apple.security.cs.allow-jit` só são necessários para compiladores JIT**, programas que fazem write->execute->write->execute repetidamente na mesma página, e um loader reflexivo que grava UMA VEZ e depois executa para sempre não precisa deles.

---

## Entropia e análise estática

Um defensor poderia perguntar: mesmo que o payload não tenha uma seção nomeada, não dá para detectá-lo medindo a entropia, já que dados comprimidos ou criptografados têm entropia alta (perto de 100%), enquanto código compilado normal tem padrões de entropia mais baixos, e um blob com 98% de entropia no LC_NOTE seria suspeito independentemente do nome que tem? O bundle dentro do LC_NOTE é codificado com XOR usando uma chave de um byte, e, como o XOR preserva exatamente o perfil de entropia dos dados originais enquanto torna todas as strings legíveis invisíveis, o bundle QuickJS original tem 80,2% de entropia e, depois do XOR, ainda tem 80,2%. Para comparação:

| Binário | Entropia |
|--------|---------|
| `/bin/bash` | 80,7% |
| bundle QuickJS (original) | 80,2% |
| bundle QuickJS (XOR) | 80,2% |
| Capability Cloaking (bundle) | 80,4% |
| binário final LRE+JS | 82,4% |
| Zlib comprimido | ~100% |

*(Valores medidos nos binários do PoC, macOS 26 / Darwin 25.5.0.)*

Um blob comprimido com zlib é imediatamente sinalizado por qualquer scanner baseado em entropia, mas um blob codificado com XOR não é, e os números importam: o bundle QuickJS, antes e depois do XOR, fica em 80,2%, estatisticamente indistinguível do `/bin/bash` (80,7%), então a entropia do arquivo inteiro não o sinaliza. Mas a entropia do arquivo inteiro é o teste fraco, e o resto do espectro mostra por quê: o binário LRE+JS mede 82,4%, *acima* do `/bin/bash`, porque o motor em `__TEXT` é denso por si só, enquanto o binário de Capability Cloaking, igual ao `/bin/bash` em 80,4%, carrega **97% do seu arquivo dentro de um único `LC_NOTE`**, com `__TEXT` sendo um stub de 16KB, e um scanner que lê a estrutura dos load commands, ou até compara o tamanho de `__TEXT` com o tamanho do arquivo, o sinaliza sem precisar de uma única string. A afirmação honesta é mais estreita e mais forte: o XOR derrota assinaturas *em nível de byte*, strings, magic bytes, nomes de seção, mas não derrota análise *estrutural*, e o contêiner do payload, um `cmd 0x31` declarado com um `data_owner` que não é da Apple e um payload desproporcional, é a superfície de alto sinal que é exatamente o que o item 3 das Orientações de detecção procura.

### Derivação dinâmica de chave

Uma chave XOR estática no `__TEXT` é uma fraqueza, já que um analista com IDA ou Hopper vê o loop de de-XOR e extrai a constante da chave imediatamente; a correção é derivar a chave em runtime de algo que já está presente no binário. O stub lê o comando LC_NOTE do próprio cabeçalho Mach-O e, entre os campos, está `note->offset`, o offset de arquivo onde os dados do payload começam, um valor que muda a cada build porque depende do tamanho do stub; por isso, o stub usa o byte baixo desse offset como chave XOR: `key = note->offset & 0xFF`. Na injeção, o mesmo offset é conhecido, então o blob é codificado com XOR usando a chave correspondente, e, em runtime, o stub lê o offset, deriva a chave e faz o de-XOR, sem nenhuma constante em `__TEXT` que revele a chave, o que significa que o analista precisa fazer engenharia reversa da lógica de derivação e calcular a chave a partir da própria estrutura do binário.

O payload JS é descriptografado in-place: os bytes no buffer do LC_NOTE passam por XOR diretamente, são enviados ao QuickJS para avaliação e depois sobrescritos com zeros, então o texto claro existe na RAM apenas durante a execução do `JS_Eval`. Há uma nuance aqui que vale abordar: scanners ingênuos baseados em seção falham porque ferramentas que só inspecionam seções executáveis ou tabelas conhecidas como `__cstring` ignoram o LC_NOTE por completo, e o payload fica fora da janela de visibilidade delas, mas regras YARA globais o pegam, já que, se um analista rodar uma regra YARA que busca no binário inteiro sem limitar a uma seção específica, as strings brutas dentro do bundle codificado com XOR não vão casar; porém, o stub do loader contém o loop de de-XOR, e o bundle original, se deixado sem codificação, seria encontrado, então a codificação XOR fecha essa lacuna: uma regra YARA ancorada em `$string in (__TEXT,__cstring)` não vê nada porque o LC_NOTE não é uma seção, e uma regra YARA que varre o arquivo inteiro não vê nada porque as strings estão codificadas com XOR em repouso.

---

## Orientações de detecção

Para o SEA, as regras YARA existentes para `NODE_SEA_BLOB`, `__NODE_SEA` e o magic `20 DA 43 01` continuam funcionando, então mantenha-as implantadas; mas, para técnicas baseadas em LRE, IOCs estáticos são insuficientes, e defensores devem:

1. **Monitore chamadas de `mprotect` que adicionam `PROT_EXEC`.** Uma transição RW->RX em memória anônima é rara, e este é o indicador comportamental de maior sinal.
2. **Procure binários que leem a si mesmos.** Um processo que faz `open` no próprio executável e lê de offsets não padrão é suspeito.
3. **Cace `LC_NOTE` (`cmd = 0x31`) com payloads grandes.** Se você controla o pipeline de build, varra binários Mach-O em busca do load command `0x31` com valores de `data_owner` que não sejam da Apple.
4. **Observe a ausência de eventos esperados.** Rede ou I/O de arquivo sem um `ES_EVENT_TYPE_NOTIFY_EXEC` correspondente significa que a atividade está acontecendo em um processo que você não viu iniciar.
5. **Monitore caminhadores de chained fixups.** O loader nativo percorre `LC_DYLD_CHAINED_FIXUPS` página por página, e um processo que acessa seu segmento `__DATA` por esse padrão é anômalo.
6. **A análise dinâmica não vê nada no nível de processo.** Sem `fork`, sem `execve`, sem `posix_spawn`, o `ES_EVENT_TYPE_AUTH_EXEC` nunca dispara, e um EDR que correlaciona comportamento com a criação de novos processos fica cego para essa execução; a evasão é precisa e derrota a telemetria de criação de processos, não a forense de memória, que um sensor monitorando transições RW->RX de `mprotect` ou varrendo a memória do processo ainda conseguiria observar.
7. **Verifique tabelas de imports em busca de `_dlsym` em binários pequenos.** Um stub que importa `_dlsym` junto com `_mmap`, `_mprotect`, `_open` e `_fstat` carrega a assinatura de um loader em memória, já que binários comuns desse tamanho raramente resolvem símbolos em runtime, e o caminhador de trie de exports existe justamente para remover esse último símbolo de resolução visível.

## A complacência do Gatekeeper

Há mais uma propriedade que vale notar: o LC_NOTE faz parte da estrutura do arquivo Mach-O, participa do layout de offsets do binário e é coberto pelo `LC_CODE_SIGNATURE`, e, como a assinatura de código faz hash do arquivo inteiro, o payload injetado está incluído nesse hash, então assine o binário em modo ad-hoc depois da injeção e o macOS o aceita. Duas ressalvas mantêm essa afirmação honesta.

Primeiro, a validação estrutural da Apple é real: o `codesign` rejeita binários com dados após o conteúdo do último load command, "no junk past end of file", e o LC_NOTE não é lixo, é um load command *declarado* com `offset` e `size` apontando para dentro do arquivo, e essa característica de ser declarado é exatamente por que ele sobrevive à validação onde um payload anexado de forma ingênua não sobreviveria. Segundo, a afirmação vale para binários compilados localmente ou não colocados em quarentena, já que um binário que carrega o atributo de quarentena passa pela checagem de notarização do Gatekeeper, que uma assinatura ad-hoc não satisfaz, e reassinar em modo ad-hoc descarta a identidade de assinatura original, então o resultado não é mais assinado pela Apple nem por Developer ID, só é confiável em máquinas que já confiam nele. Dentro desses limites, o ponto se sustenta: packers, injetores e cryptors normalmente quebram a assinatura de código, forçando o binário a ser despido, reassinado ou executado com exceções de SIP, enquanto o embutimento de payload em LC_NOTE não introduz nenhuma violação dessas, e o binário permanece estrutural e criptograficamente válido sob execução local.

---

## Repositório

Código-fonte completo de todos os PoCs em **[github.com/machinecase/lre-injector](https://github.com/machinecase/lre-injector)**, incluindo stubs de loader, o injetor de LC_NOTE, geradores de payload, o build do bundle QuickJS, o loader Mach-O nativo com suporte a chained fixups e o protótipo de resolvedor direto de símbolos.

### Trabalho futuro

Três direções estendem esta pesquisa:

1. **Parser da trie de exports do shared cache.** Substituir a última chamada `dlsym` exige interpretar a trie de exports centralizada do shared cache do dyld, cuja base do cache é acessível via `_dyld_get_shared_cache_range`, e o trabalho restante é interpretar as estruturas `CacheImageInfoExtra` para localizar o offset da trie de cada subimagem dentro do cache.
2. **Suporte a ARM64e.** O parser de chained fixups atualmente trata `DYLD_CHAINED_PTR_64_OFFSET` (formato 6), e adicionar `DYLD_CHAINED_PTR_ARM64E_USERLAND` (formato 9) permitiria suportar binários com ponteiros autenticados.
3. **Payload multi-runtime.** A arquitetura de Capability Cloaking é agnóstica de runtime, já que o mesmo contêiner LC_NOTE pode carregar Lua, Python (via MicroPython) ou shellcode ARM64 nativo, e construir um bootstrap mínimo que autodetecte o formato do payload generalizaria a técnica.

---

## Atualização (2026-09-11): o macOS 26.6.1 endureceu o caminho de payload no final do arquivo

A afirmação em *A complacência do Gatekeeper* de que você pode "assinar o binário em modo ad-hoc após a injeção e o macOS aceita" deixou de ser verdadeira no macOS 26.6.1 (Darwin 25.6.0). Este post foi verificado no Darwin 25.5.0, onde o pipeline original, com o payload anexado após o fim de `__LINKEDIT`, o `LC_NOTE` apontando para ele e `codesign -f -s -` no resultado, ainda assinava e rodava. No 26.6.1, o mesmo pipeline morre na assinatura: o `codesign` falha com `main executable failed strict validation`, e o `ldid -S` falha da mesma forma, com `end >= size - 0x10`.

A causa raiz não é o `LC_NOTE`. Ambas as ferramentas agora calculam o fim do conteúdo assinável a partir das *estruturas* de `__LINKEDIT` (function starts, trie de exports, chained fixups, assinatura de código), e não do `filesize` do segmento, então qualquer byte depois da última estrutura declarada é lixo, e um build de controle com dados de payload no final e **sem `LC_NOTE` algum** é rejeitado da mesma forma, o que isola o load command dos bytes finais. Estender `filesize`/`vmsize` de `__LINKEDIT` para cobrir o payload também não ajuda: a validação lê as estruturas, não os limites do segmento.

A correção espelha o que o Dart realmente entrega: em um binário real de `dart compile exe`, a nota `__dart_app_snap` aponta para *dentro de um segmento mapeado*, antes de `__LINKEDIT`, e não depois dele. Então o pipeline atualizado coloca o blob em uma seção real em tempo de link (`.section __DATA,__lre_note` mais `.incbin`), depois **remove a entrada da seção do cabeçalho do segmento** para que o payload permaneça apenas como bytes de lacuna anônimos dentro do intervalo de `__DATA`, sem nome de seção visível no `otool -l`, aplica o patch do `LC_NOTE` à mão no padding do cabeçalho apontando para esses bytes e assina em modo ad-hoc por último. O código-fonte do stub não mudou; ambas as variantes (zlib e XOR com chave dinâmica) rodam com `exit=0` no 26.6.1, e a variante de chave dinâmica ainda mede 80,4% de entropia no arquivo inteiro, batendo com os números acima. O layout de payload no final do arquivo continua morto no 26.6.1 com as duas ferramentas padrão: o `ldid` também calcula o fim do conteúdo assinável a partir das estruturas de `__LINKEDIT`, então estender o `filesize` do segmento para cobrir o payload não muda sua asserção, e uma reassinatura pura com `codesign` de dados finais falha da mesma forma. Uma concessão é honesta de declarar: o payload agora vive dentro do intervalo de um segmento mapeado em vez de fora de todos os segmentos, o que custa a propriedade de "não estar em nenhum segmento" que o layout original tinha, embora o stub ainda o leia do disco via `open` + `mmap` do próprio arquivo. E uma pegadinha para o stub de chave dinâmica: seções posicionadas pelo linker ficam em offsets alinhados a 0x100, então `offset & 0xFF` deriva a chave 0 e o stub a rejeita, corrigido com alguns bytes de padding na seção e apontando a nota para `section_offset + K`.

Os scripts de build para as duas variantes, `build_cloak.sh` (zlib) e `build_cloak_dyn.sh` (chave dinâmica), estão no repositório.

---

*Parte 3 da série.*  
*[Parte 1: evasão de defesa com SEA](/pt/posts/sea-node-defenseEvasion/) · [Parte 2: engenharia reversa de AOT do Dart no macOS](/pt/posts/dart-reverse-macos/)*
