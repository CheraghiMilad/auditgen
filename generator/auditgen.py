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

def filter_service_rules(service_data, rule_type):
    if rule_type == 'all':
        all_rules = []
        for key in ['watch', 'syscall']:
            if key in service_data:
                all_rules.extend(service_data[key])
        return all_rules
    return service_data.get(rule_type, [])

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
    rules = []

    for tech_id, rule_type in techniques_list:
        if '.' in tech_id:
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
        else:
            if tech_id in combined_data:
                tech_obj = combined_data[tech_id]
                matched = filter_rules(tech_obj.get('rules', []), rule_type)
                if matched:
                    print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for technique: {tech_id}")
                    rules.extend(matched)
                else:
                    print(f"{Fore.YELLOW}[!] No matching rules for technique: {tech_id}")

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

    categorized_rules = []  # List of tuples (category_name, [rules])

    if services:
        print(f"{Fore.CYAN}\n[ Services ]")
        for name, rule_type in services:
            if name in service_rules:
                service_data = service_rules[name]
                matched_rules = filter_service_rules(service_data, rule_type)
                if matched_rules:
                    print(f"{Fore.GREEN}[+] {len(matched_rules)} {rule_type} rule(s) for service: {name}")
                    categorized_rules.append((f"Service: {name}", matched_rules))
                else:
                    print(f"{Fore.YELLOW}[!] 0 {rule_type} rule(s) found for service: {name}")
            else:
                print(f"{Fore.RED}[-] Service not found: {name}")

    if techniques:
        print(f"{Fore.CYAN}\n[ MITRE Techniques ]")
        for tech_id, rule_type in techniques:
            matched_rules = []
            if '.' in tech_id:
                base, sub = tech_id.split('.', 1)
                if base in combined_techniques and 'subtechniques' in combined_techniques[base]:
                    sub_key = f"{base}.{sub}"
                    sub_data = combined_techniques[base]['subtechniques'].get(sub_key)
                    if sub_data:
                        matched = filter_rules(sub_data['rules'], rule_type)
                        if matched:
                            print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for sub-technique: {sub_key}")
                            matched_rules.extend(matched)
                        else:
                            print(f"{Fore.YELLOW}[!] No matching rules for sub-technique: {sub_key}")
                    else:
                        print(f"{Fore.RED}[-] Sub-technique not found: {sub_key}")
                else:
                    print(f"{Fore.RED}[-] Technique or sub-techniques section missing: {tech_id}")
            else:
                if tech_id in combined_techniques:
                    tech_obj = combined_techniques[tech_id]
                    matched = filter_rules(tech_obj.get('rules', []), rule_type)
                    if matched:
                        print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for technique: {tech_id}")
                        matched_rules.extend(matched)
                    else:
                        print(f"{Fore.YELLOW}[!] No matching rules for technique: {tech_id}")

                    sub_techs = tech_obj.get('subtechniques', {})
                    for sub_id, sub_obj in sub_techs.items():
                        matched_sub = filter_rules(sub_obj.get('rules', []), rule_type)
                        if matched_sub:
                            print(f"{Fore.GREEN}[+] {len(matched_sub)} {rule_type} rule(s) for sub-technique: {sub_id}")
                            matched_rules.extend(matched_sub)
                else:
                    print(f"{Fore.RED}[-] Technique not found: {tech_id}")

            if matched_rules:
                categorized_rules.append((f"Technique: {tech_id}", matched_rules))

    if not categorized_rules:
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
            for category, rules in categorized_rules:
                f.write(f"# === {category} ===\n")
                for rule in rules:
                    if isinstance(rule, dict):
                        if 'description' in rule:
                            f.write(f"# {rule['description']}\n")
                        f.write(rule['rule'] + '\n')
                    else:
                        f.write(str(rule) + '\n')
                f.write('\n')  # separate categories with a blank line
        print(f"{Fore.MAGENTA}\n✅ Rules written to: {os.path.abspath(output_path)}")
    except Exception as e:
        print(f"{Fore.RED}[Error] Failed to write to file '{output_path}': {e}")

def check_strict_filter_consistency(services, techniques):
    all_filters = [rule_type for _, rule_type in services + techniques]
    unique_filters = set(all_filters)

    if len(unique_filters) > 1:
        print(f"{Fore.RED}[Error] Inconsistent filter types detected among services and techniques:")
        print(f"         Found: {', '.join(unique_filters)}")
        print("         All filters must be the same (e.g., all 'watch' or all 'syscall').")
        return False
    return True

def list_items(list_type):
    if list_type == 'service':
        services = load_json_rules('data/service_rules.json')
        if services:
            print(f"{Fore.CYAN}[Available Services]")
            for key in sorted(services.keys()):
                print(f" - {key}")
    elif list_type == 'technique':
        techniques = load_json_rules('data/techniques_combined.json')
        if techniques:
            print(f"{Fore.CYAN}[Available Techniques]")
            for tech_id in sorted(techniques.keys()):
                print(f" - {tech_id}")
                subtechs = techniques[tech_id].get('subtechniques', {})
                for sub_id in sorted(subtechs.keys()):
                    print(f"   - {sub_id}")
    else:
        print(f"{Fore.RED}[Error] Invalid list type: {list_type}. Use 'service' or 'technique'.")

def create_parser():
    parser = argparse.ArgumentParser(
        prog='auditgen.py',
        description=(
            'Auditd Rule Generator CLI\n'
            'Generate auditd rules based on system services and MITRE ATT&CK techniques.'
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )

    common_help = (
        'Provide a list of items with optional rule type filter.\n'
        'Format : name:type\n'
        'Example: ssh:watch T1059:syscall T1059.003:all\n\n'
        'Types:\n'
        '  watch   - Only rules starting with "-w"\n'
        '  syscall - Only rules starting with "-a"\n'
        '  all     - Include all rule types (default)'
    )

    parser.add_argument(
        '--service',
        nargs='+',
        metavar='SERVICE[:TYPE]',
        help=f'Target services.\n{common_help}'
    )

    parser.add_argument(
        '--technique',
        nargs='+',
        metavar='TECHNIQUE[:TYPE]',
        help=f'MITRE ATT&CK technique or sub-technique IDs.\n{common_help}'
    )

    parser.add_argument(
        '--output',
        default='output/audit.rules',
        metavar='PATH',
        help='Output file path (default: output/audit.rules)'
    )

    parser.add_argument(
        '--list',
        choices=['service', 'technique'],
        help='List available services or MITRE techniques.'
    )

    return parser


def main():
    parser = create_parser()
    args = parser.parse_args()

    if args.list:
        list_items(args.list)
        return

    if not any([args.service, args.technique]):
        parser.print_help()
        return

    services = parse_name_type_list(args.service)
    techniques = parse_name_type_list(args.technique)

    if not check_strict_filter_consistency(services, techniques):
        return

    generate_rules(services, techniques, args.output)

if __name__ == '__main__':
    main()
