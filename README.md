# Log Sentinel

Ferramenta de linha de comando (CLI) em Python para triagem automatizada de logs de sistema e aplicação. Filtra ocorrências críticas, normaliza assinaturas de erro para evitar ruído de IPs/IDs dinâmicos e exporta relatórios estruturados em `.csv` e `.txt`.

## Problema resolvido

Em ambientes de suporte e infraestrutura, analisar arquivos de log manualmente para identificar falhas recorrentes 
é lento e sujeito a erro.
O **Log Sentinel** processa arquivos linha a linha (sem carregar o arquivo inteiro na memória), agrupa falhas semelhantes e entrega um resumo rápido para diagnóstico.
