"""
Log Analyzer - Ferramenta de análise de segurança em logs
Autor: Pedro Henrique Basilio
GitHub: github.com/Pebasilio
"""

import re
import argparse
import json
import sys
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter


# ─────────────────────────────────────────────
# CONFIGURAÇÕES DE DETECÇÃO
# ─────────────────────────────────────────────

# Limiar de tentativas para classificar um IP como suspeito
THRESHOLD_FAILED_LOGINS = 5

# Padrões regex que indicam atividade maliciosa nos logs
MALICIOUS_PATTERNS = [
    r"(sql\s*injection|union\s+select|drop\s+table|insert\s+into)",   # SQL Injection
    r"(<script>|javascript:|onerror=|onload=)",                        # XSS
    r"(\.\./|\.\.\\|%2e%2e%2f)",                                       # Path Traversal
    r"(\/etc\/passwd|\/etc\/shadow|\/proc\/self)",                     # LFI
    r"(cmd\.exe|powershell|wget\s+http|curl\s+http)",                  # RCE tentativas
]

# Códigos HTTP que indicam erros relevantes para segurança
ERROR_CODES = {"400", "401", "403", "404", "405", "429", "500", "502", "503"}


# ─────────────────────────────────────────────
# CORES ANSI PARA OUTPUT NO TERMINAL
# ─────────────────────────────────────────────

class Colors:
    RED     = "\033[91m"   # Crítico
    YELLOW  = "\033[93m"   # Aviso
    GREEN   = "\033[92m"   # OK / seguro
    BLUE    = "\033[94m"   # Informação
    CYAN    = "\033[96m"   # Destaques
    BOLD    = "\033[1m"
    RESET   = "\033[0m"


def colorize(text: str, color: str) -> str:
    """Aplica cor ANSI ao texto (desativado se output for redirecionado)."""
    if not sys.stdout.isatty():
        return text  # Sem cor se output for arquivo/pipe
    return f"{color}{text}{Colors.RESET}"


# ─────────────────────────────────────────────
# PARSER DE LINHAS DE LOG
# ─────────────────────────────────────────────

# Regex para o formato Combined Log Format (Apache/Nginx padrão)
LOG_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})'          # IP do cliente
    r'\s+\S+\s+\S+\s+'                            # ident e usuário (ignorados)
    r'\[(?P<datetime>[^\]]+)\]'                    # Data e hora
    r'\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"'  # Método HTTP e caminho
    r'\s+(?P<status>\d{3})'                        # Código de status HTTP
    r'\s+(?P<size>\S+)'                            # Tamanho da resposta
    r'(?:\s+"(?P<referer>[^"]*)")?'                # Referer (opcional)
    r'(?:\s+"(?P<agent>[^"]*)")?'                  # User-Agent (opcional)
)


def parse_line(line: str) -> dict | None:
    """
    Recebe uma linha de log e retorna um dicionário com os campos extraídos.
    Retorna None se a linha não corresponder ao formato esperado.
    """
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    return match.groupdict()


# ─────────────────────────────────────────────
# ANÁLISE DE SEGURANÇA
# ─────────────────────────────────────────────

def is_malicious_request(path: str) -> str | None:
    """
    Verifica se o caminho da requisição contém padrões de ataque conhecidos.
    Retorna o nome do tipo de ataque encontrado, ou None se for limpo.
    """
    path_lower = path.lower()

    attack_names = [
        "SQL Injection",
        "XSS (Cross-Site Scripting)",
        "Path Traversal",
        "Local File Inclusion",
        "Remote Code Execution",
    ]

    for i, pattern in enumerate(MALICIOUS_PATTERNS):
        if re.search(pattern, path_lower, re.IGNORECASE):
            return attack_names[i]

    return None


def analyze_log(filepath: str) -> dict:
    """
    Lê o arquivo de log linha a linha e compila estatísticas de segurança.
    Retorna um dicionário com todos os dados coletados para o relatório.
    """
    path = Path(filepath)

    # Validação do arquivo
    if not path.exists():
        print(colorize(f"[ERRO] Arquivo não encontrado: {filepath}", Colors.RED))
        sys.exit(1)

    if path.stat().st_size == 0:
        print(colorize(f"[AVISO] Arquivo vazio: {filepath}", Colors.YELLOW))
        sys.exit(1)

    # Estruturas de dados para coleta de métricas
    ip_requests      = Counter()         # Total de requisições por IP
    ip_errors        = defaultdict(int)  # Erros 4xx/5xx por IP
    ip_failed_logins = defaultdict(int)  # Tentativas falhas de login (401)
    attack_attempts  = []                # Lista de requisições maliciosas detectadas
    status_counter   = Counter()         # Contagem de todos os status HTTP
    top_paths        = Counter()         # Caminhos mais acessados
    total_lines      = 0
    parsed_lines     = 0
    skipped_lines    = 0

    print(colorize(f"\n[*] Analisando: {filepath}", Colors.CYAN))
    print(colorize("─" * 50, Colors.BLUE))

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            total_lines += 1
            entry = parse_line(line)

            # Linha que não corresponde ao formato — ignora e registra
            if not entry:
                skipped_lines += 1
                continue

            parsed_lines += 1
            ip     = entry["ip"]
            status = entry["status"]
            path_  = entry["path"]

            # Contabiliza requisições totais por IP
            ip_requests[ip] += 1

            # Contabiliza distribuição de status HTTP
            status_counter[status] += 1

            # Registra os caminhos mais acessados
            top_paths[path_] += 1

            # Detecta erros HTTP relevantes para segurança
            if status in ERROR_CODES:
                ip_errors[ip] += 1

            # Detecta tentativas de login falhas (HTTP 401 = Unauthorized)
            if status == "401":
                ip_failed_logins[ip] += 1

            # Verifica se o caminho contém padrões de ataque
            attack_type = is_malicious_request(path_)
            if attack_type:
                attack_attempts.append({
                    "ip":          ip,
                    "datetime":    entry["datetime"],
                    "method":      entry["method"],
                    "path":        path_,
                    "status":      status,
                    "attack_type": attack_type,
                })

    # IPs com tentativas acima do limiar = suspeitos
    suspicious_ips = {
        ip: count
        for ip, count in ip_failed_logins.items()
        if count >= THRESHOLD_FAILED_LOGINS
    }

    return {
        "filepath":       filepath,
        "analyzed_at":    datetime.now().isoformat(),
        "total_lines":    total_lines,
        "parsed_lines":   parsed_lines,
        "skipped_lines":  skipped_lines,
        "ip_requests":    dict(ip_requests.most_common(10)),
        "ip_errors":      dict(sorted(ip_errors.items(), key=lambda x: -x[1])[:10]),
        "suspicious_ips": suspicious_ips,
        "attack_attempts": attack_attempts,
        "status_counter": dict(status_counter),
        "top_paths":      dict(top_paths.most_common(10)),
    }


# ─────────────────────────────────────────────
# EXIBIÇÃO DE RESULTADOS NO TERMINAL
# ─────────────────────────────────────────────

def print_report(data: dict) -> None:
    """Imprime o relatório formatado no terminal com cores e seções."""

    print(colorize("\n╔══════════════════════════════════════╗", Colors.BOLD))
    print(colorize("║      RELATÓRIO DE ANÁLISE DE LOGS    ║", Colors.BOLD))
    print(colorize("╚══════════════════════════════════════╝", Colors.BOLD))

    # Resumo geral
    print(colorize("\n📊 RESUMO GERAL", Colors.CYAN))
    print(f"  Arquivo   : {data['filepath']}")
    print(f"  Analisado : {data['analyzed_at']}")
    print(f"  Linhas totais  : {data['total_lines']}")
    print(f"  Linhas válidas : {data['parsed_lines']}")
    print(f"  Linhas ignoradas: {data['skipped_lines']}")

    # Distribuição de status HTTP
    print(colorize("\n📈 DISTRIBUIÇÃO DE STATUS HTTP", Colors.CYAN))
    for status, count in sorted(data["status_counter"].items()):
        bar = "█" * min(count, 40)
        color = Colors.RED if status.startswith(("4", "5")) else Colors.GREEN
        print(f"  {status}  {colorize(bar, color)}  {count}")

    # Top 10 IPs por volume de requisições
    print(colorize("\n🌐 TOP IPs POR REQUISIÇÕES", Colors.CYAN))
    for ip, count in list(data["ip_requests"].items())[:10]:
        flag = colorize(" ⚠ SUSPEITO", Colors.RED) if ip in data["suspicious_ips"] else ""
        print(f"  {ip:<18} {count:>6} requisições{flag}")

    # IPs suspeitos (brute force / credential stuffing)
    print(colorize("\n🚨 IPs SUSPEITOS (brute force / login falho)", Colors.RED))
    if data["suspicious_ips"]:
        for ip, count in data["suspicious_ips"].items():
            print(colorize(f"  ► {ip:<18} {count} tentativas falhas", Colors.RED))
    else:
        print(colorize("  Nenhum IP suspeito detectado.", Colors.GREEN))

    # Tentativas de ataque detectadas por padrão de payload
    print(colorize("\n💀 TENTATIVAS DE ATAQUE DETECTADAS", Colors.RED))
    if data["attack_attempts"]:
        for attempt in data["attack_attempts"]:
            print(colorize(f"\n  ► {attempt['attack_type']}", Colors.RED))
            print(f"    IP      : {attempt['ip']}")
            print(f"    Data    : {attempt['datetime']}")
            print(f"    Método  : {attempt['method']}")
            print(f"    Status  : {attempt['status']}")
            # Trunca o path para não poluir o terminal
            path_display = attempt["path"][:80] + "..." if len(attempt["path"]) > 80 else attempt["path"]
            print(f"    Payload : {colorize(path_display, Colors.YELLOW)}")
    else:
        print(colorize("  Nenhum ataque detectado nos padrões monitorados.", Colors.GREEN))

    # Top caminhos mais acessados
    print(colorize("\n📂 TOP CAMINHOS MAIS ACESSADOS", Colors.CYAN))
    for path_, count in list(data["top_paths"].items())[:10]:
        path_display = path_[:60] + "..." if len(path_) > 60 else path_
        print(f"  {path_display:<65} {count:>5}")

    print(colorize("\n─" * 50, Colors.BLUE))


# ─────────────────────────────────────────────
# EXPORTAÇÃO DE RELATÓRIO JSON
# ─────────────────────────────────────────────

def export_json(data: dict, output_path: str) -> None:
    """
    Serializa os dados da análise em um arquivo JSON.
    Útil para integração com SIEMs ou dashboards externos.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    print(colorize(f"\n[✓] Relatório JSON salvo em: {output_path}", Colors.GREEN))


# ─────────────────────────────────────────────
# INTERFACE DE LINHA DE COMANDO (CLI)
# ─────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    """Define e retorna o parser de argumentos da CLI."""

    parser = argparse.ArgumentParser(
        prog="analyzer",
        description="🔍 Log Analyzer — Ferramenta de detecção de atividade suspeita em logs HTTP",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Exemplos de uso:
  python analyzer.py sample_logs/access.log
  python analyzer.py sample_logs/access.log --json reports/relatorio.json
  python analyzer.py sample_logs/access.log --threshold 10
        """
    )

    # Argumento posicional: caminho do arquivo de log
    parser.add_argument(
        "logfile",
        help="Caminho para o arquivo de log no formato Apache/Nginx Combined Log"
    )

    # Argumento opcional: exportar JSON
    parser.add_argument(
        "--json",
        metavar="OUTPUT",
        help="Exporta o resultado em JSON para o caminho especificado\nEx: --json reports/resultado.json"
    )

    # Argumento opcional: limiar de tentativas falhas
    parser.add_argument(
        "--threshold",
        type=int,
        default=THRESHOLD_FAILED_LOGINS,
        metavar="N",
        help=f"Número mínimo de logins falhos para marcar IP como suspeito (padrão: {THRESHOLD_FAILED_LOGINS})"
    )

    return parser


# ─────────────────────────────────────────────
# PONTO DE ENTRADA
# ─────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # Atualiza o limiar globalmente com o valor passado pela CLI
    global THRESHOLD_FAILED_LOGINS
    THRESHOLD_FAILED_LOGINS = args.threshold

    # Executa a análise
    data = analyze_log(args.logfile)

    # Exibe o relatório no terminal
    print_report(data)

    # Exporta JSON se solicitado
    if args.json:
        export_json(data, args.json)


if __name__ == "__main__":
    main()