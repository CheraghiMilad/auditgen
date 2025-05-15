import argparse
import json
import os
from colorama import Fore, Style, init

# Initialize colorama for colored output
init(autoreset=True)

def load_json_rules(file_path):
    """
    Load JSON rules from the given file path with exception handling.
    Returns an empty dict if file not found or JSON is invalid.
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Fore.RED}[Error] File not found: {file_path}")
    except json.JSONDecodeError:
        print(f"{Fore.RED}[Error] Invalid JSON format in {file_path}")
    except Exception as e:
        print(f"{Fore.RED}[Error] Unexpected error loading {file_path}: {e}")
    return {}

def filter_rules(rules, rule_type):
    """
    Filter rules based on the rule_type:
    - 'watch'  => rules starting with '-w'
    - 'syscall'=> rules starting with '-a'
    - 'all'    => all rules
    """
    if rule_type == 'all':
        return rules
    filtered = []
    for rule in rules:
        rule_line = rule['rule'] if isinstance(rule, dict) else str(rule)
        if rule_type == 'watch' and rule_line.strip().startswith('-w'):
            filtered.append(rule)
        elif rule_type == 'syscall' and rule_line.strip().startswith('-a'):
            filtered.append(rule)
    return filtered

def parse_name_type_list(arg_list):
    """
    Parse list of strings like 'name:type' into list of tuples (name, type)
    with validation of type ('watch', 'syscall', 'all').
    Defaults to 'all' if type missing or unknown.
    """
    valid_types = {'watch', 'syscall', 'all'}
    parsed = []
    for item in arg_list or []:
        if ':' in item:
            name, rule_type = item.split(':', 1)
            rule_type = rule_type.lower()
            if rule_type not in valid_types:
                print(f"{Fore.YELLOW}[!] Warning: Unknown filter type '{rule_type}' for '{name}', defaulting to 'all'")
                rule_type = 'all'
        else:
            name = item
            rule_type = 'all'
        parsed.append((name, rule_type))
    return parsed

def generate_rules(services, techniques, sub_techniques, output_path):
    """
    Load rules from JSON files, filter based on user input,
    and write matched rules to output file.
    """
    # Load all rules once
    service_rules = load_json_rules('data/service_rules.json')
    technique_rules = load_json_rules('data/technique_rules.json')
    sub_technique_rules = load_json_rules('data/sub_technique_rules.json')

    rules = []

    def process_category(category_name, items, rules_dict):
        if not items:
            return
        print(f"{Fore.CYAN}\n[ {category_name} ]")
        for name, filter_type in items:
            if name in rules_dict:
                matched_rules = filter_rules(rules_dict[name], filter_type)
                if matched_rules:
                    print(f"{Fore.GREEN}[+] {len(matched_rules)} {filter_type} rule(s) for {category_name[:-1].lower()}: {name}")
                else:
                    print(f"{Fore.YELLOW}[!] 0 {filter_type} rule(s) found for {category_name[:-1].lower()}: {name}")
                rules.extend(matched_rules)
            else:
                print(f"{Fore.RED}[-] {category_name[:-1]} not found in rules: {name}")

    process_category("Services", services, service_rules)
    process_category("Techniques", techniques, technique_rules)
    process_category("Sub-Techniques", sub_techniques, sub_technique_rules)

    if not rules:
        print(f"{Fore.YELLOW}\n[!] No matching rules found. Output file will not be created.")
        return

    # Ensure output directory exists
    dir_name = os.path.dirname(output_path)
    if dir_name:
        try:
            os.makedirs(dir_name, exist_ok=True)
        except PermissionError:
            print(f"{Fore.RED}[Error] Permission denied: cannot create directory '{dir_name}'")
            return
        except Exception as e:
            print(f"{Fore.RED}[Error] Failed to create directory '{dir_name}': {e}")
            return

    # Write rules to output file
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            for rule in rules:
                if isinstance(rule, dict):
                    if 'description' in rule:
                        f.write(f"# {rule['description']}\n")
                    f.write(rule['rule'] + '\n')
                else:
                    f.write(str(rule) + '\n')
    except Exception as e:
        print(f"{Fore.RED}[Error] Failed to write to file '{output_path}': {e}")
        return

    print(f"{Fore.MAGENTA}\n✅ Rules written to: {os.path.abspath(output_path)}")

def create_parser():
    """
    Create and return the argument parser.
    """
    parser = argparse.ArgumentParser(
        description='Auditd Rule Generator CLI - Generate auditd rules based on services and MITRE ATT&CK techniques',
        formatter_class=argparse.RawTextHelpFormatter
    )
    common_help = (
        'List of targets with optional rule type filter\n'
        'Format: name:type\n'
        'Example: ssh:watch cron:syscall\n'
        'Types:\n'
        '  watch   - rules starting with -w\n'
        '  syscall - rules starting with -a\n'
        '  all     - include all rules (default)'
    )
    parser.add_argument('--service', nargs='+', help=f"Target services.\n{common_help}")
    parser.add_argument('--technique', nargs='+', help=f"MITRE ATT&CK technique IDs.\n{common_help}")
    parser.add_argument('--sub-technique', nargs='+', help=f"MITRE ATT&CK sub-technique IDs.\n{common_help}")
    parser.add_argument('--output', default='output/audit.rules', help='Output file path (default: output/audit.rules)')
    return parser

def main():
    parser = create_parser()
    args = parser.parse_args()

    if not any([args.service, args.technique, args.sub_technique]):
        parser.print_help()
        return

    services = parse_name_type_list(args.service)
    techniques = parse_name_type_list(args.technique)
    sub_techniques = parse_name_type_list(args.sub_technique)

    generate_rules(services, techniques, sub_techniques, args.output)

if __name__ == '__main__':
    main()
