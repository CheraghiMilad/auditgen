import argparse
import json
import os
from colorama import Fore, Style, init

# Initialize colorama for colored output
init(autoreset=True)

def load_json_rules(file_path):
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

def process_techniques_combined(techniques_list, combined_data):
    """
    Process MITRE techniques and sub-techniques from combined JSON.
    """
    rules = []

    for tech_id, rule_type in techniques_list:
        if '.' in tech_id:  # sub-technique
            base, sub = tech_id.split('.', 1)
            if base in combined_data and 'subtechniques' in combined_data[base]:
                sub_key = f"{base}.{sub}"
                sub_data = combined_data[base]['subtechniques'].get(sub_key)
                if sub_data:
                    matched = filter_rules(sub_data['rules'], rule_type)
                    if matched:
                        print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for sub-technique: {sub_key}")
                        rules.extend(matched)
                    else:
                        print(f"{Fore.YELLOW}[!] No matching rules for sub-technique: {sub_key}")
                else:
                    print(f"{Fore.RED}[-] Sub-technique not found: {sub_key}")
            else:
                print(f"{Fore.RED}[-] Technique or sub-techniques section missing: {tech_id}")
        else:  # main technique
            if tech_id in combined_data:
                tech_obj = combined_data[tech_id]
                matched = filter_rules(tech_obj.get('rules', []), rule_type)
                if matched:
                    print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for technique: {tech_id}")
                    rules.extend(matched)
                else:
                    print(f"{Fore.YELLOW}[!] No matching rules for technique: {tech_id}")

                # add sub-techniques
                sub_techs = tech_obj.get('subtechniques', {})
                for sub_id, sub_obj in sub_techs.items():
                    matched_sub = filter_rules(sub_obj.get('rules', []), rule_type)
                    if matched_sub:
                        print(f"{Fore.GREEN}[+] {len(matched_sub)} {rule_type} rule(s) for sub-technique: {sub_id}")
                        rules.extend(matched_sub)
            else:
                print(f"{Fore.RED}[-] Technique not found: {tech_id}")
    return rules

def generate_rules(services, techniques, output_path):
    service_rules = load_json_rules('data/service_rules.json')
    combined_techniques = load_json_rules('data/techniques_combined.json')

    rules = []

    # Services section (unchanged)
    if services:
        print(f"{Fore.CYAN}\n[ Services ]")
        for name, rule_type in services:
            if name in service_rules:
                matched_rules = filter_rules(service_rules[name], rule_type)
                if matched_rules:
                    print(f"{Fore.GREEN}[+] {len(matched_rules)} {rule_type} rule(s) for service: {name}")
                else:
                    print(f"{Fore.YELLOW}[!] 0 {rule_type} rule(s) found for service: {name}")
                rules.extend(matched_rules)
            else:
                print(f"{Fore.RED}[-] Service not found: {name}")

    # Techniques and sub-techniques (combined now)
    if techniques:
        print(f"{Fore.CYAN}\n[ MITRE Techniques ]")
        rules.extend(process_techniques_combined(techniques, combined_techniques))

    if not rules:
        print(f"{Fore.YELLOW}\n[!] No matching rules found. Output file will not be created.")
        return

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

    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            for rule in rules:
                if isinstance(rule, dict):
                    if 'description' in rule:
                        f.write(f"# {rule['description']}\n")
                    f.write(rule['rule'] + '\n')
                else:
                    f.write(str(rule) + '\n')
        print(f"{Fore.MAGENTA}\n✅ Rules written to: {os.path.abspath(output_path)}")
    except Exception as e:
        print(f"{Fore.RED}[Error] Failed to write to file '{output_path}': {e}")

def create_parser():
    parser = argparse.ArgumentParser(
        description='Auditd Rule Generator CLI - Generate auditd rules based on services and MITRE ATT&CK techniques',
        formatter_class=argparse.RawTextHelpFormatter
    )
    common_help = (
        'List of targets with optional rule type filter\n'
        'Format: name:type\n'
        'Example: ssh:watch T1059:syscall T1059.003:all\n'
        'Types:\n'
        '  watch   - rules starting with -w\n'
        '  syscall - rules starting with -a\n'
        '  all     - include all rules (default)'
    )
    parser.add_argument('--service', nargs='+', help=f"Target services.\n{common_help}")
    parser.add_argument('--technique', nargs='+', help=f"MITRE ATT&CK technique or sub-technique IDs.\n{common_help}")
    parser.add_argument('--output', default='output/audit.rules', help='Output file path (default: output/audit.rules)')
    return parser

def main():
    parser = create_parser()
    args = parser.parse_args()

    if not any([args.service, args.technique]):
        parser.print_help()
        return

    services = parse_name_type_list(args.service)
    techniques = parse_name_type_list(args.technique)

    generate_rules(services, techniques, args.output)

if __name__ == '__main__':
    main()
