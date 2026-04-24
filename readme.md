# 🔍 Log Analyzer

Ferramenta de análise de segurança em logs HTTP desenvolvida em Python. Detecta IPs suspeitos, tentativas de brute force, padrões de ataque (SQL Injection, XSS, Path Traversal, LFI, RCE) e gera relatórios formatados no terminal ou em JSON.

---

## ⚙️ Funcionalidades

- Detecção de **brute force** por tentativas de login falhas (HTTP 401)
- Identificação de padrões de ataque: **SQL Injection, XSS, Path Traversal, LFI, RCE**
- Estatísticas de **distribuição de status HTTP**
- Ranking dos **IPs mais ativos** e **caminhos mais acessados**
- **Exportação em JSON** para integração com SIEMs ou dashboards
- CLI completa com argumentos customizáveis

---

## 🚀 Como usar

### Instalação

```bash
git clone https://github.com/seu-usuario/log-analyzer.git
cd log-analyzer
```

Nenhuma dependência externa — usa apenas bibliotecas padrão do Python 3.10+.

### Uso básico

```bash
python analyzer.py sample_logs/access.log
```

### Exportar relatório em JSON

```bash
python analyzer.py sample_logs/access.log --json reports/resultado.json
```

### Customizar limiar de IPs suspeitos

```bash
python analyzer.py sample_logs/access.log --threshold 10
```

### Ver todos os argumentos

```bash
python analyzer.py --help
```

---

## 📋 Formato de log suportado

O analisador suporta o formato **Apache/Nginx Combined Log Format**:

```
192.168.1.1 - - [22/Apr/2026:08:01:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"
```

---

## 🧪 Teste com arquivo de exemplo

```bash
python analyzer.py sample_logs/access.log --json reports/teste.json
```

O arquivo `sample_logs/access.log` contém cenários de teste incluindo brute force, SQL Injection, XSS, Path Traversal e RCE.

---

## 📊 Exemplo de output

```
╔══════════════════════════════════════╗
║      RELATÓRIO DE ANÁLISE DE LOGS    ║
╚══════════════════════════════════════╝

📊 RESUMO GERAL
  Arquivo   : sample_logs/access.log
  Linhas totais  : 24
  Linhas válidas : 23
  Linhas ignoradas: 1

🚨 IPs SUSPEITOS (brute force / login falho)
  ► 10.0.0.5          8 tentativas falhas

 TENTATIVAS DE ATAQUE DETECTADAS
  ► SQL Injection
    IP      : 203.0.113.99
    Payload : /search?q=1' UNION SELECT username,password FROM users--
```

---

## 🗂️ Estrutura do projeto

```
log-analyzer/
├── analyzer.py          # Script principal
├── sample_logs/
│   └── access.log       # Log de exemplo para testes
├── reports/             # Relatórios JSON gerados
└── README.md
```

---

## 📌 Padrões de ataque monitorados

| Tipo              | Exemplos de payload detectado                        |
|-------------------|------------------------------------------------------|
| SQL Injection     | `UNION SELECT`, `DROP TABLE`, `INSERT INTO`          |
| XSS               | `<script>`, `javascript:`, `onerror=`                |
| Path Traversal    | `../../`, `%2e%2e%2f`                                |
| Local File Inclusion | `/etc/passwd`, `/etc/shadow`, `/proc/self`        |
| Remote Code Execution | `cmd.exe`, `powershell`, `wget http`, `curl http` |

---

## 🛡️ Sobre

Projeto desenvolvido como parte do portfólio de cibersegurança. Demonstra aplicação prática de análise de logs, detecção de ameaças e automação com Python.

**Autor:** Pedro Henrique Trindade 
**GitHub:** [https://github.com/Pebasilio] 
**LinkedIn:** [linkedin.com/in/pedrohenrique-basilio-t](https://linkedin.com/in/pedrohenrique-basilio-t)