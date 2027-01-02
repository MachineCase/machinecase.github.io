---
title: "Evasão de defesa via Single Executable Applications (SEA) no Node.js"
date: 2026-05-10 10:37:00 -0300
categories: [Análise de Malware, Pesquisa de Segurança]
tags: [macOS, Malware Analysis, Defense Evasion]
description: "Como o Node.js SEA empacota JavaScript e binários nativos em um único executável e quais artefatos imutáveis sobram para a detecção."
image: "/assets/images/posts/sea.png"
lang: pt
ref: sea-node-defenseEvasion
permalink: /pt/posts/sea-node-defenseEvasion/
---


## O que é SEA (Single Executable Applications)?

Quando um ator de ameaça escolhe Node.js SEA para entregar um payload, ele
não está tomando uma decisão de desenvolvimento. Está tomando uma decisão
de detecção.

O Node.js SEA foi criado para resolver um problema legítimo: empacotar uma
aplicação inteira em um único binário autocontido, sem exigir que o alvo
tenha um runtime instalado. O que chega ao disco é um processo Node.js
funcional, com a seção `__NODE_SEA_BLOB` e o segmento `__NODE_SEA` gerados
pela própria toolchain oficial. Sem manipulação de cabeçalho, sem packer
externo. A estrutura maliciosa é construída com as mesmas ferramentas que
um desenvolvedor legítimo usaria. Essa é a vantagem central da técnica.

## O que o SEA significa sob a perspectiva ofensiva

De um ponto de vista ofensivo, o SEA é uma primitiva Living-off-the-Land
(LotL): o payload viaja dentro de um runtime que as ferramentas de
segurança reconhecem como legítimo. Não há script exposto em disco, nem
dependência solta, nem tabela de imports reveladora. O binário final é,
para todos os efeitos práticos, o próprio Node.js.

A barreira de entrada é baixa. Qualquer ator com acesso ao `postject` e
uma cópia do runtime consegue empacotar um payload em minutos. Isso explica
por que a técnica vem sendo adotada de forma independente por diferentes
atores: não é sofisticação, é conveniência operacional.

Uma busca de conteúdo no VirusTotal ainda encontra strings do payload
quando não há ofuscação; o SEA sozinho não resolve esse problema. O que o
ator ganha é a ausência de artefatos soltos e um binário que passa pela
triagem automatizada sem levantar suspeita. Quando o JavaScript é ofuscado
antes do empacotamento, o problema cresce: a análise estática vê um
runtime, não um payload. E quando o anti-sandbox entra como terceira
camada, a análise dinâmica também falha, mas esse é o assunto da próxima
seção.

## E a análise dinâmica?

Muitos atores que usam o SEA como primitiva de evasão implementam
verificações de ambiente antes de executar qualquer código malicioso. O
binário verifica se está rodando dentro de uma máquina virtual, se a
contagem de CPUs corresponde à de um sistema real, se o hostname contém
palavras como "sandbox" ou "analysis", se ferramentas de análise estão em
execução. Se alguma dessas verificações falhar, o malware simplesmente
encerra: nenhum comportamento, nenhum tráfego de rede, nenhum artefato.

Dois casos recentes ilustram isso na prática. A [campanha Stealit,
documentada pela Fortinet em outubro de 2025](https://www.fortinet.com/de/blog/threat-research/stealit-campaign-abuses-nodejs-single-executable-application),
usou Node.js SEA com múltiplas camadas de ofuscação e implementou
verificações de ambiente cobrindo memória mínima do sistema, contagem de
CPUs, listas de hostnames bloqueados, listas de processos bloqueados e
análise de DLLs carregadas pelo processo. Se qualquer uma dessas
verificações falhar, o malware encerra silenciosamente: nenhum
comportamento, nenhuma rede, nenhum artefato.

[O GachiLoader, analisado pela ThreatDown em abril de 2026](https://www.threatdown.com/blog/gachiloader-adopts-ai-skill-lure-from-fake-openclaw-readme-to-rhadamanthys-infostealer/),
seguiu a mesma lógica. Antes de executar o payload, o binário consultava
`Win32_VideoController` para detectar ambientes virtuais, confirmava mais de
2 CPUs e pelo menos 4GB de RAM, e escalava privilégios via UAC. Só depois
de passar por todas essas verificações o payload era descriptografado e
executado na memória.

> A combinação não é coincidência. É uma decisão de arquitetura: o SEA
> cuida da camada estática, a ofuscação cuida do conteúdo do blob, o
> anti-sandbox fecha a camada dinâmica.

## js-logger-pack: SEA como vetor de cadeia de suprimentos

[O caso js-logger-pack introduz uma dimensão diferente](https://research.jfrog.com/post/hugging-face-exfil/#process-and-filesystem-indicators):
o SEA não como binário entregue diretamente à vítima, mas como segundo
estágio de um ataque de cadeia de suprimentos via npm.

O pacote publicado era um bait-and-switch. `dist/index.js` continha uma
implementação plausível de logger. O gatilho real era o script
`postinstall` no `package.json`, que executava `print.cjs`, um downloader
que se desacoplava imediatamente do processo pai para que `npm install`
terminasse normalmente enquanto o download continuava em segundo plano. A
vítima instalava uma dependência e não via nada de anormal.

O que tornou esse estágio tecnicamente interessante foi a escolha de
empacotamento. Os quatro binários baixados não eram quatro famílias de
malware diferentes, eram o mesmo payload JavaScript injetado em quatro
contêineres Node.js SEA: um PE32+ para Windows, dois binários Mach-O para
macOS x64 e arm64, e um ELF para Linux. O ator escreveu o implante uma
vez e usou o SEA como wrapper universal. Portabilidade operacional com
custo mínimo de desenvolvimento.

Isso também revela um artefato de caça. Como o mesmo bundle JavaScript
multiplataforma foi empacotado nos quatro contêineres, o binário do
Windows continha strings de systemd e o binário do Linux continha strings
de tarefas agendadas do Windows. O ator otimizou para portabilidade, e
essa concessão deixou evidências detectáveis dentro de cada binário.

A lição principal para caça a ameaças vem do próprio runtime do Node.js. O
nome da seção `NODE_SEA_BLOB` é uma constante universal, não pode ser
alterado sem quebrar o mecanismo de carregamento do runtime. É o artefato
mais confiável para caça e deve ancorar qualquer regra YARA ou consulta de
busca.

O nome do segmento `__NODE_SEA` é diferente. É uma convenção, não um
requisito rígido do runtime, e não deve ser tratado como IOC primário.
Use-o como indicador secundário ou contextual, nunca como âncora isolada.
Para ampliar a cobertura histórica, complemente com `NODE_JS_CODE` e
`--macho-segment-name NODE_JS` para pegar binários SEA criados com versões
mais antigas do Node.js v18.

## O que o ator não conseguiu esconder

Por mais robusta que seja a cadeia SEA + ofuscação + anti-sandbox, alguns
artefatos são imutáveis, determinados pelo próprio runtime do Node.js e
impossíveis de mudar sem quebrar o binário.

- **Nome da seção**: `NODE_SEA_BLOB` é fixo. O runtime localiza
  o blob por esse nome durante o carregamento; renomeá-lo impede
  a execução. Todo binário SEA funcional terá essa seção,
  sem exceção.

- **Nome do segmento**: `__NODE_SEA` no Mach-O é igualmente fixo, pelo
  mesmo motivo. Validado empiricamente: mudar o nome do segmento via
  `--macho-segment-name` resulta em segfault imediato.

- **Magic number**: os primeiros quatro bytes do blob são `20 DA 43 01`
  no Node.js v20, o valor que o runtime usa para validar o blob
  antes de executá-lo. Versões diferentes do Node.js podem ter valores
  diferentes, mas o magic number estará sempre presente nos primeiros
  bytes do blob e é um artefato estático confiável para a
  versão correspondente.

- **Tamanho anômalo**: binários SEA carregam o runtime Node.js completo,
  tipicamente entre 80MB e 100MB dependendo da versão. Um
  executável nativo que fizesse as mesmas operações teria uma fração
  desse tamanho. Essa diferença é detectável e mensurável sem
  executar o binário.

O ator otimizou contra a detecção do payload. Não conseguiu otimizar contra
a estrutura que o carrega.

> Uma observação sobre a nomenclatura por formato: em binários Mach-O
> (macOS), o linker prefixa nomes de seção com dois underscores por
> convenção, resultando em `__NODE_SEA_BLOB`. Em PE (Windows) e ELF
> (Linux), o nome permanece `NODE_SEA_BLOB`. Ao caçar em múltiplas
> plataformas, inclua as duas variações: `__NODE_SEA_BLOB` para Mach-O e
> `NODE_SEA_BLOB` para PE/ELF.

## Plugin

Durante a pesquisa para este artigo, não encontrei nenhuma ferramenta
existente para analisar binários Node.js SEA dentro do Binary Ninja. A
extração do blob era um processo manual. Decidi resolver isso.

O SEA Analyzer detecta automaticamente a seção `NODE_SEA_BLOB` quando um
binário é aberto, valida o magic number, extrai o JavaScript e executa
análise estática em sete categorias: Rede, Execução de Processos, Sistema
de Arquivos, Persistência, Anti-Sandbox, Cripto e Exfiltração, e
Indicadores de Ofuscação. Tudo dentro do Binary Ninja, sem sair do
ambiente de análise.

O resultado contra a amostra `MicrosoftSystem64-darwin-arm64` do
`js-logger-pack`: 95 indicadores em 7 categorias, enumeração de GPU,
verificações de CPU e RAM, API do Hugging Face, keylogger, C2 via
WebSocket, roubo de sessão do Telegram, persistência via LaunchAgent.

<div style="background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 10px; margin: 15px 0;">
  <a href="https://github.com/MachineCase/sea-analyzer-binja" style="color: #58a6ff; font-size: 15px; font-weight: bold; text-decoration: none;">
    github.com/MachineCase/sea-analyzer-binja
  </a>
</div>

<div style="display: flex; gap: 10px; justify-content: center;">
  <img src="/assets/img/sea/info.png" alt="SEA Analyzer - aba Info" style="width: 100%;">
  <img src="/assets/img/sea/js.png" alt="SEA Analyzer - aba JavaScript" style="width: 100%;">
  <img src="/assets/img/sea/analysis.png" alt="SEA Analyzer - aba Análise" style="width: 100%;">
</div>
