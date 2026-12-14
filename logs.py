
                          #PROGRAMA DE FILTRAGEM DE LOGS
                          

import argparse 
import csv
import re
from collections import Counter
from datetime import datetime
from pathlib import Path


SEVERITIES = {"ERROR", "CRITICAL"}  #cria um conjunto com leveis de erros

 #pré compila para deixar o programa mais rapido

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:,\d+)?|\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})?\s*\[?(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)\]?\s*:?\s*(?P<message>.*)$",
    re.IGNORECASE,
)        

  # agrupa trechos que combinam por um padrão fixo de texto.
def extract_error_signature(message: str) -> str:
    """Agrupa mensagens parecidas removendo IDs, IPs ou números variáveis."""
    cleaned = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<IP>", message)
    cleaned = re.sub(r"\b\d+\b", "<NUM>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    if ":" in cleaned:
        prefix = cleaned.split(":", 1)[0].strip()
        if 2 <= len(prefix) <= 60:
            return prefix

    return cleaned[:80] if cleaned else "UnspecifiedError"

#ler e filtra logs.
def parse_log_file(log_path: Path, target_levels: set[str]) -> list[dict]:
    """Lê o arquivo de log linha a linha e retorna os registros filtrados."""
    findings = [] # guarda cada erro encontrado 

#evita que o arquivo corrompa ao abrir o arquivo
    with log_path.open("r", encoding="utf-8", errors="replace") as file:
        for line_number, raw_line in enumerate(file, start=1):
            line = raw_line.strip()
            if not line:
                continue

            match = LOG_PATTERN.match(line)
            
            if match:
                #seta o level de erro.
                level = (match.group("level") or "").upper()
                timestamp = match.group("timestamp") or "N/A"
                message = match.group("message") or line
                
            else:
                
                upper_line = line.upper()
                matched_level = next((lvl for lvl in target_levels if lvl in upper_line), None)
                if not matched_level:
                    continue
                level = matched_level
                timestamp = "N/A"
                message = line

            if level in target_levels:
                findings.append(
                    {
                        "line": line_number,
                        "timestamp": timestamp,
                        "level": level,
                        "signature": extract_error_signature(message),
                        "message": message,
                    }
                )

    return findings


def build_summary(findings: list[dict]) -> tuple[Counter, Counter]:
    """Conta ocorrências por severidade e por assinatura de erro."""
    by_level = Counter(item["level"] for item in findings)
    by_signature = Counter((item["level"], item["signature"]) for item in findings)
    return by_level, by_signature


def save_csv_report(findings: list[dict], output_csv: Path) -> None:
    """Salva os eventos filtrados em CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["line", "timestamp", "level", "signature", "message"]

    with output_csv.open("w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)


def save_txt_report(
    log_path: Path,
    findings: list[dict],
    by_level: Counter,
    by_signature: Counter,
    output_txt: Path,
) -> None:
    """Gera um relatório executivo em texto para suporte/triagem."""
    output_txt.parent.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        "=" * 60,
        "LOG SENTINEL - RELATÓRIO DE ANÁLISE DE LOGS",
        "=" * 60,
        f"Gerado em : {now_str}",
        f"Arquivo   : {log_path}",
        f"Total ach.: {len(findings)} ocorrência(s) crítica(s)/erro(s)",
        "",
        "--- RESUMO POR SEVERIDADE ---",
    ]

    if by_level:
        for level, count in sorted(by_level.items()):
            lines.append(f"  {level:<10} : {count}")
    else:
        lines.append("  Nenhum erro encontrado.")

    lines.extend(["", "--- TOP ERROS AGRUPADOS ---"])
    if by_signature:
        for (level, signature), count in by_signature.most_common():
            lines.append(f"  [{count}x] ({level}) {signature}")
    else:
        lines.append("  Nenhuma assinatura de erro registrada.")

    lines.append("=" * 60)
    output_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analisa arquivos .log filtrando ERROR e CRITICAL e gera relatórios em CSV e TXT."
    )
    parser.add_argument("logfile", type=Path, help="Caminho para o arquivo .log")
    parser.add_argument(
        "--levels",
        nargs="+",
        default=["ERROR", "CRITICAL"],
        help="Níveis de log para filtrar (padrão: ERROR CRITICAL)",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=Path("reports/log_report.csv"),
        help="Caminho do relatório CSV (padrão: reports/log_report.csv)",
    )
    parser.add_argument(
        "--txt-out",
        type=Path,
        default=Path("reports/log_report.txt"),
        help="Caminho do relatório TXT (padrão: reports/log_report.txt)",
    )

    args = parser.parse_args()

    if not args.logfile.exists():
        raise FileNotFoundError(f"Arquivo de log não encontrado: {args.logfile}")

    target_levels = {lvl.upper() for lvl in args.levels}
    findings = parse_log_file(args.logfile, target_levels)
    by_level, by_signature = build_summary(findings)

    save_csv_report(findings, args.csv_out)
    save_txt_report(args.logfile, findings, by_level, by_signature, args.txt_out)

    print(f"Análise concluída: {len(findings)} eventos encontrados.")
    print(f"Relatório CSV : {args.csv_out}")
    print(f"Relatório TXT : {args.txt_out}")


if __name__ == "__main__":
    main()
