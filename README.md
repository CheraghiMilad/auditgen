# auditgen

Auditgen is a command-line tool designed to generate tailored `auditd` rules based on specific **services** and **MITRE ATT\&CK** techniques/sub-techniques. The idea for this tool emerged from real-world challenges encountered while working with various organizations:

1. The **default auditd configuration** produces an overwhelming amount of logs, making it difficult for many companies to store, manage, and retain them efficiently.
2. In production environments—especially in **service-oriented companies**—the overhead caused by default audit rules led to serious performance issues and disruptions in service delivery.

Auditgen addresses these problems by producing focused, role-specific audit rules tailored to each client or server’s actual function within the network. This significantly reduces log volume and system overhead, while empowering blue teams to create custom configurations based on real threats.

---

## 🔧 Key Features

* **Service-Based Rules**: Generate file monitoring (`-w`) and syscall auditing (`-a`) rules by service name.
* **MITRE ATT\&CK Integration**: Retrieve rules linked to specific techniques and sub-techniques (e.g., `T1059`, `T1059.003`).
* **Tactic Filtering**: Filter service rules by MITRE ATT\&CK tactic (case-insensitive).
* **Rule Type Filters**: Choose between `watch`, `syscall`, or `all` rule types.
* **Listing Utilities**: Display available services or techniques using `--list service` or `--list technique`.
* **Organized Output**: Rules are grouped under clear headers (e.g., `# === Service: ssh ===`, `# === Technique: T1059 ===`).

---

## 📁 Project Structure

```
/ (project root)
├── data/
│   ├── service_rules.json           # Service-specific rule definitions
│   └── techniques_combined.json     # MITRE ATT&CK techniques & sub-techniques
├── generator/
│   └── auditgen.py                  # Main CLI script
├── output/                          # Default output directory for generated rules
└── README.md                        # This documentation file
```

---

## 🛠 Requirements

* Python 3.7+
* Dependencies:

  ```bash
  colorama package
  ```

---

## 🚀 Installation

1. **Clone the repository**:

   ```bash
   git clone <repo-url> auditgen
   cd auditgen/generator
   ```
2. **Install dependencies**:

   ```bash
   pip install colorama
   ```

---

## 📌 Usage

```bash
python3 generator/auditgen.py [OPTIONS]
```

### Options

| Option        | Description                                                                  |
| ------------- | ---------------------------------------------------------------------------- |
| `--service`   | List of services with optional rule type filter (e.g., `ssh:watch`).         |
| `--technique` | List of MITRE ATT\&CK techniques/sub-techniques (e.g., `T1059.003:syscall`). |
| `--tactic`    | Filter service rules by MITRE ATT\&CK tactic (e.g., `Execution`).            |
| `--output`    | Output file path (default: `output/audit.rules`).                            |
| `--list`      | Print available services or techniques (`service` or `technique`).           |

### Rule Types

* `watch`: Includes rules starting with `-w` (file system monitoring)
* `syscall`: Includes rules starting with `-a` (syscall auditing)
* `all`: Includes both (default)

---

## 🧪 Examples

1. **Generate watch rules for SSH service**:

   ```bash
   python3 auditgen.py --service ssh:watch
   ```

2. **Generate all rules for MITRE technique T1059**:

   ```bash
   python3 auditgen.py --technique T1059
   ```

3. **Generate syscall rules for T1059.003 sub-technique**:

   ```bash
   python3 auditgen.py --technique T1059.003:syscall
   ```

4. **Filter SSH rules by Execution tactic**:

   ```bash
   python3 auditgen.py --service ssh --tactic Execution
   ```

---

## 🤝 Contributing

Contributions are welcome! If you’d like to add new services, techniques, or bug fixes, feel free to open an issue or submit a pull request.

---

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for more information.
