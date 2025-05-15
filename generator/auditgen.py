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
    out = []
    for rule in rules:
        line = rule['rule'] if isinstance(rule, dict) else str(rule)
        line = line.strip()
        if rule_type == 'watch' and line.startswith('-w'):
            out.append(rule)
        elif rule_type == 'syscall' and line.startswith('-a'):
            out.append(rule)
    return out

def filter_service_rules(service_data, rule_type, tactic_filter=None):
    # initial aggregation of all rules by type
    if rule_type == 'all':
        rules = service_data.get('watch', []) + service_data.get('syscall', [])
    else:
        rules = service_data.get(rule_type, [])
    # filter the tactic on each rule
    if tactic_filter:
        tf = tactic_filter.lower()
        filtered = []
        for rule in rules:
            t = rule.get('tactic', '')
            if isinstance(t, str) and t.lower() == tf:
                filtered.append(rule)
        return filtered
    return rules

def parse_name_type_list(arg_list):
    valid_types = {'watch','syscall','all'}
    parsed = []
    for item in arg_list or []:
        if ':' in item:
            name, t = item.split(':',1)
            t = t.lower()
            if t not in valid_types:
                print(f"{Fore.YELLOW}[!] Warning: Unknown filter type '{t}' for '{name}', defaulting to 'all'")
                t = 'all'
        else:
            name, t = item, 'all'
        parsed.append((name,t))
    return parsed

def process_techniques_combined(techniques_list, combined_data):
    rules = []
    for tech_id, rule_type in techniques_list:
        if '.' in tech_id:
            base, sub = tech_id.split('.',1)
            sub_key = f"{base}.{sub}"
            sub_data = combined_data.get(base,{}).get('subtechniques',{}).get(sub_key)
            if sub_data:
                matched = filter_rules(sub_data.get('rules',[]), rule_type)
                if matched:
                    print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for sub-technique: {sub_key}")
                    rules.extend(matched)
                else:
                    print(f"{Fore.YELLOW}[!] No matching rules for sub-technique: {sub_key}")
            else:
                print(f"{Fore.RED}[-] Sub-technique not found: {sub_key}")
        else:
            tech_obj = combined_data.get(tech_id)
            if tech_obj:
                # techniques
                matched = filter_rules(tech_obj.get('rules',[]), rule_type)
                if matched:
                    print(f"{Fore.GREEN}[+] {len(matched)} {rule_type} rule(s) for technique: {tech_id}")
                    rules.extend(matched)
                else:
                    print(f"{Fore.YELLOW}[!] No matching rules for technique: {tech_id}")
                # sub techniques
                for sub_id, sub_obj in tech_obj.get('subtechniques',{}).items():
                    matched_sub = filter_rules(sub_obj.get('rules',[]), rule_type)
                    if matched_sub:
                        print(f"{Fore.GREEN}[+] {len(matched_sub)} {rule_type} rule(s) for sub-technique: {sub_id}")
                        rules.extend(matched_sub)
            else:
                print(f"{Fore.RED}[-] Technique not found: {tech_id}")
    return rules

def check_strict_filter_consistency(services, techniques):
    all_filters = [t for _,t in services+techniques]
    unique = set(all_filters)
    if len(unique)>1:
        print(f"{Fore.RED}[Error] Inconsistent filter types detected: {', '.join(unique)}")
        print("All filters must be the same (e.g., all 'watch' or all 'syscall').")
        return False
    return True

def list_items(list_type):
    if list_type=='service':
        data = load_json_rules('data/service_rules.json')
        print(f"{Fore.CYAN}[Available Services]")
        for key in sorted(data.keys()):
            print(f" - {key}")
    elif list_type=='technique':
        data = load_json_rules('data/techniques_combined.json')
        print(f"{Fore.CYAN}[Available Techniques]")
        for tech_id, tech_obj in sorted(data.items()):
            print(f" - {tech_id}")
            for sub in sorted(tech_obj.get('subtechniques',{}).keys()):
                print(f"   - {sub}")
    else:
        print(f"{Fore.RED}[Error] Invalid list type: {list_type}")

def generate_rules(services, techniques, output_path, tactic_filter=None):
    service_rules = load_json_rules('data/service_rules.json')
    combined_techniques = load_json_rules('data/techniques_combined.json')
    categorized = []

    # --- Services ---
    if services:
        print(f"{Fore.CYAN}\n[ Services ]")
        for name, rtype in services:
            sd = service_rules.get(name)
            if not sd:
                print(f"{Fore.RED}[-] Service not found: {name}")
                continue
            matched = filter_service_rules(sd, rtype, tactic_filter)
            if matched:
                print(f"{Fore.GREEN}[+] {len(matched)} {rtype} rule(s) for service: {name}")
                categorized.append((f"Service: {name}", matched))
            else:
                print(f"{Fore.YELLOW}[!] 0 {rtype} rule(s) for service: {name} with tactic '{tactic_filter}'")

    # --- MITRE Techniques ---
    if techniques:
        print(f"{Fore.CYAN}\n[ MITRE Techniques ]")
        tech_rules = process_techniques_combined(techniques, combined_techniques)
        if tech_rules:
            categorized.append(("MITRE Techniques", tech_rules))

    if not categorized:
        print(f"{Fore.YELLOW}\n[!] No matching rules found. Output file will not be created.")
        return

    os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
    with open(output_path,'w',encoding='utf-8') as f:
        for category, rules in categorized:
            f.write(f"# === {category} ===\n")
            for rule in rules:
                if isinstance(rule, dict):
                    desc = rule.get('description','')
                    if desc: f.write(f"# {desc}\n")
                    f.write(rule['rule']+"\n")
                else:
                    f.write(str(rule)+"\n")
            f.write("\n")
    print(f"{Fore.MAGENTA}\n Rules written to: {os.path.abspath(output_path)}")

def create_parser():
    p = argparse.ArgumentParser(prog='auditgen.py',
        description='Auditd Rule Generator CLI')
    common = ('Provide list of items with optional rule type filter.\n'
              'Format: name:type  e.g. ssh:watch T1059:syscall\n'
              'Types: watch, syscall, all')
    p.add_argument('--service', nargs='+', metavar='SERVICE[:TYPE]', help=common)
    p.add_argument('--technique', nargs='+', metavar='TECH[:TYPE]', help=common)
    p.add_argument('--tactic', metavar='TACTIC', help='Filter services by tactic')
    p.add_argument('--output', default='output/audit.rules', metavar='PATH',
                   help='Output file path')
    p.add_argument('--list', choices=['service','technique'],
                   help='List available services or techniques')
    return p

def main():
    parser = create_parser()
    args = parser.parse_args()

    if args.list:
        list_items(args.list)
        return

    if not args.service and not args.technique:
        parser.print_help()
        return

    services = parse_name_type_list(args.service)
    techniques = parse_name_type_list(args.technique)
    if not check_strict_filter_consistency(services, techniques):
        return

    tactic_filter = args.tactic
    generate_rules(services, techniques, args.output, tactic_filter)

if __name__=='__main__':
    main()
