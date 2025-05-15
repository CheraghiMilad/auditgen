# auditgen

The idea for this tool came from real-world challenges I encountered while working with various organizations:

1. The `default auditd configuration` generates an overwhelming amount of logs, making it difficult for many companies to store, manage, and retain them efficiently.

2. In production environments—especially in `service-oriented companies` —the auditd overhead caused by default rules led to serious performance issues and disrupted service delivery.

This tool aims to generate focused, role-specific audit rules, tailored to each client or server’s actual purpose in the network.
By doing so, it significantly reduces log volume and system overhead, while also empowering blue teams to create custom auditd configurations based on **services**, **techniques**, or **sub-techniques** from the **MITRE ATT&CK** framework

## Auditd Rule Generator CLI

A simple command-line tool to generate `auditd` rules based on **services** and **MITRE ATT&CK** techniques.  
This project allows you to input **service names**, **techniques**, and **sub-techniques** to extract relevant audit rules and save them to a file.


## Project Structure
```
/
├── data/
│ ├── service_rules.json # Rules related to services
│ ├── technique_rules.json # Rules related to techniques
│ └── sub_technique_rules.json # Rules related to sub-techniques
├── output/ # Default folder for output files
├── auditgen.py # Main script of the project
└── README.md # This README file
```

## Requirements

1. Python 3.7 or higher  
2. Install the required package:  

```bash
pip3 install colorama
```

## How to Run

```bash
python3 auditgen.py [OPTIONS]
```


#### Option	Description

* --service	::: List of services with optional rule type filter.  
    * Format: name:type e.g., ssh:watch cron:syscall

* --technique ::: List of MITRE ATT&CK techniques in the same format as services.
    * Format: name:type e.g., T1059:watch T1563:syscall

* --sub-technique	List of MITRE ATT&CK sub-techniques in the same format
    * Format: name:type e.g., T1059.004:watch T1563.001:syscall

* --output	Output file name (default: output/audit.rules)


## Rule types can be one of:

* Rules that monitor file paths (rules starting with `-w`)

* Rules that monitor system calls (rules starting with `-a`)

* All related rules (this is the default)

    
## Usage Examples

1. Generate watch type rules for the ssh service only:

    ```bash
    python auditgen.py --service ssh:watch
    ```

2. Generate all rules related to the MITRE ATT&CK technique T1059:

    ```bash
    python auditgen.py --technique T1059
    ```

3. Generate rules for a specific sub-technique:

    ```bash
    python auditgen.py --sub-technique T1059.001:syscall
    ```

4. Generate combined rules for multiple services and techniques with different filters and save to a custom file:

    ```bash
    python auditgen.py --service ssh:watch cron:syscall --technique T1059:all T1003:watch
    ```

5. Mix services, techniques, and sub-techniques together:

    ```bash
    python auditgen.py --service ssh --technique T1059 --sub-technique T1059.003:watch
    ```


## Contributing

#### Pull requests, ideas, and feedback are welcome!
Feel free to contribute by adding new services or techniques to the JSON datasets If you have any questions or need further help, just ask!


## License

#### This project is licensed under the MIT License.
