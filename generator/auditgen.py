import argparse
import json
import os
from colorama import Fore, Style, init

# Initialize colorama for colored output
init(autoreset=True)

# Define the path to the unified JSON file
UNIFIED_RULES_FILE = 'data/unified_audit_rules.json' # Make sure this file exists with the new structure

def load_json_rules(file_path):
    """Loads JSON data from a specified file."""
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

# --- Helper for parsing arguments with types ---
def parse_name_type_list(arg_list):
    """
    Parses a list of arguments that may include a type filter (e.g., "ssh:watch", "T1059:syscall").
    Returns a list of (name, type_filter_str) tuples.
    """
    valid_types = {'watch', 'syscall', 'all'}
    parsed_items = []

    if not arg_list: # Handle None or empty list gracefully
        return []

    for item in arg_list:
        name, rule_type = item, 'all' # Default type is 'all'
        if ':' in item:
            name, type_str = item.split(':', 1)
            type_str = type_str.lower()
            if type_str not in valid_types:
                print(f"{Fore.YELLOW}[!] Warning: Unknown filter type '{type_str}' for '{name}', defaulting to 'all'")
            rule_type = type_str
        parsed_items.append((name, rule_type))
    return parsed_items

# --- New Filtering Logic ---

def applies_rule_type_filter(rule_string, rule_type_filter):
    """Checks if a rule string matches the given 'watch' or 'syscall' type filter."""
    if rule_type_filter == 'all':
        return True
    line = rule_string.strip()
    if rule_type_filter == 'watch' and line.startswith('-w'):
        return True
    if rule_type_filter == 'syscall' and line.startswith('-a'):
        return True
    return False

def get_filtered_rules(unified_data, tactic_filter=None, technique_filters=None, service_filters=None, exclude_noisy=False):
    """
    Traverses the unified JSON data to collect rules based on provided filters.

    Args:
        unified_data (dict): The loaded unified audit rules JSON data.
        tactic_filter (str, optional): Filter by MITRE ATT&CK Tactic name (e.g., "Execution").
        technique_filters (list, optional): List of (Technique ID, rule_type) tuples.
        service_filters (list, optional): List of (Service Name, rule_type) tuples.
        exclude_noisy (bool): If True, exclude rules marked as "noisy".

    Returns:
        list: A list of rule dictionaries matching the criteria.
    """
    matched_rules = []

    if not unified_data:
        return []

    # Normalize input filters to lowercase for case-insensitive matching
    tactic_filter_lower = tactic_filter.lower() if tactic_filter else None

    # Pre-process technique and service filters for faster lookup
    # This is where the original error was, `service_filters` or `technique_filters` could be None
    # if `parse_name_type_list` returned None. Now it returns [], so the `if service_filters` check is fine.
    tech_id_to_type = {tup[0]: tup[1] for tup in technique_filters} if technique_filters else {}
    service_name_to_type = {tup[0]: tup[1] for tup in service_filters} if service_filters else {}


    for tactic_full_key, tactic_data in unified_data.items():
        current_tactic_name = tactic_full_key.split('_', 1)[-1]

        if tactic_filter_lower and current_tactic_name.lower() != tactic_filter_lower:
            continue

        for tech_id, tech_obj in tactic_data.get('techniques', {}).items():
            
            # Determine if this technique (or any of its sub-techniques) is targeted by the filter
            is_tech_or_subtech_targeted = False
            if tech_id_to_type:
                if tech_id in tech_id_to_type:
                    is_tech_or_subtech_targeted = True
                else: # Check if any sub-technique of this technique is targeted
                    for sub_tech_id_filter_key in tech_id_to_type.keys():
                        if sub_tech_id_filter_key.startswith(tech_id + '.'):
                            is_tech_or_subtech_targeted = True
                            break
            else: # No technique filters provided, so consider all techniques
                is_tech_or_subtech_targeted = True

            if not is_tech_or_subtech_targeted:
                continue


            # --- Process rules directly under the technique ---
            tech_type_filter = tech_id_to_type.get(tech_id) # Get specific type filter for this tech_id

            for rule_obj in tech_obj.get('rules', []):
                if exclude_noisy and rule_obj.get('noisy', False):
                    continue

                # Rule type filter for this technique's rules
                if tech_type_filter and not applies_rule_type_filter(rule_obj.get('rule_string', ''), tech_type_filter):
                    continue

                # Service filter logic
                service_match = False
                if service_name_to_type: # If any service filter is present
                    rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                    for req_service_name, req_service_type in service_name_to_type.items():
                        if req_service_name.lower() in rule_services_lower:
                            if applies_rule_type_filter(rule_obj.get('rule_string', ''), req_service_type):
                                service_match = True
                                break
                else: # No service filter, so all services implicitly match
                    service_match = True

                if service_match:
                    matched_rules.append(rule_obj)
                    # print(f"{Fore.GREEN}[+] Added rule for technique {tech_id}: {rule_obj.get('description', 'No description')}")


            # --- Process sub-techniques ---
            for sub_tech_id, sub_tech_obj in tech_obj.get('subtechniques', {}).items():
                
                # Check if this sub-technique is specifically targeted
                is_subtech_targeted = False
                if tech_id_to_type:
                    if sub_tech_id in tech_id_to_type:
                        is_subtech_targeted = True
                else:
                    is_subtech_targeted = True # No tech filters, so all sub-techs are candidates

                if not is_subtech_targeted:
                    continue

                sub_tech_type_filter = tech_id_to_type.get(sub_tech_id) # Get specific type filter for this sub_tech_id

                for rule_obj in sub_tech_obj.get('rules', []):
                    if exclude_noisy and rule_obj.get('noisy', False):
                        continue

                    # Rule type filter for this sub-technique's rules
                    if sub_tech_type_filter and not applies_rule_type_filter(rule_obj.get('rule_string', ''), sub_tech_type_filter):
                        continue

                    service_match = False
                    if service_name_to_type:
                        rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                        for req_service_name, req_service_type in service_name_to_type.items():
                            if req_service_name.lower() in rule_services_lower:
                                if applies_rule_type_filter(rule_obj.get('rule_string', ''), req_service_type):
                                    service_match = True
                                    break
                    else:
                        service_match = True

                    if service_match:
                        matched_rules.append(rule_obj)
                        # print(f"{Fore.GREEN}[+] Added rule for sub-technique {sub_tech_id}: {rule_obj.get('description', 'No description')}")

    return matched_rules


# --- Main Functions ---

def list_items(list_type):
    """Lists available services, tactics, techniques, or sub-techniques."""
    unified_data = load_json_rules(UNIFIED_RULES_FILE)
    if not unified_data:
        return

    if list_type == 'service':
        print(f"{Fore.CYAN}[Available Services]")
        all_services = set()
        for tactic_data in unified_data.values():
            for tech_obj in tactic_data.get('techniques', {}).values():
                for rule_obj in tech_obj.get('rules', []):
                    all_services.update(rule_obj.get('services', []))
                for sub_tech_obj in tech_obj.get('subtechniques', {}).values():
                    for rule_obj in sub_tech_obj.get('rules', []):
                        all_services.update(rule_obj.get('services', []))
        for service in sorted(all_services):
            print(f" - {service}")
    elif list_type == 'tactic':
        print(f"{Fore.CYAN}[Available Tactics]")
        for tactic_key in sorted(unified_data.keys()):
            print(f" - {tactic_key.split('_', 1)[-1]}") # Print just the name, not "Tactic_"
    elif list_type == 'technique':
        print(f"{Fore.CYAN}[Available Techniques and Sub-Techniques]")
        for tactic_data in unified_data.values():
            for tech_id, tech_obj in sorted(tactic_data.get('techniques', {}).items()):
                print(f" - {tech_id}: {tech_obj.get('name', 'N/A')}")
                for sub_tech_id, sub_tech_obj in sorted(tech_obj.get('subtechniques', {}).items()):
                    print(f"   - {sub_tech_id}: {sub_tech_obj.get('name', 'N/A')}")
    else:
        print(f"{Fore.RED}[Error] Invalid list type: {list_type}. Choose from 'service', 'tactic', 'technique'.")


def generate_rules(service_filters, technique_filters, output_path, tactic_filter=None, exclude_noisy=False):
    """
    Generates the audit rules file based on the selected criteria.
    """
    unified_data = load_json_rules(UNIFIED_RULES_FILE)
    if not unified_data:
        return

    print(f"{Fore.CYAN}\n[ Generating Rules ]")
    print(f"  Tactic Filter: {tactic_filter if tactic_filter else 'None'}")
    print(f"  Technique Filters: {technique_filters if technique_filters else 'All'}")
    print(f"  Service Filters: {service_filters if service_filters else 'All'}")
    print(f"  Exclude Noisy: {exclude_noisy}")


    matched_rules = get_filtered_rules(
        unified_data,
        tactic_filter=tactic_filter,
        technique_filters=technique_filters,
        service_filters=service_filters,
        exclude_noisy=exclude_noisy
    )

    if not matched_rules:
        print(f"{Fore.YELLOW}\n[!] No matching rules found with the specified filters. Output file will not be created.")
        return

    # Remove duplicates if any (e.g., same rule referenced by multiple services/techniques)
    unique_rules = {}
    for rule in matched_rules:
        unique_rules[rule['rule_string']] = rule

    final_rules_to_write = list(unique_rules.values())

    os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("# Generated Audit Rules\n\n")
        for rule in final_rules_to_write:
            desc = rule.get('description', '')
            if desc:
                f.write(f"# {desc}\n")
            f.write(rule['rule_string'] + "\n\n")
    print(f"{Fore.MAGENTA}\nRules written to: {os.path.abspath(output_path)}")

def create_parser():
    """Creates the argument parser for the CLI."""
    p = argparse.ArgumentParser(
        prog='auditgen.py',
        description='Auditd Rule Generator CLI for MITRE ATT&CK and Service-Specific Rules.'
    )
    common = ('Provide list of items with optional rule type filter.\n'
              'Format: name[:type]  e.g. ssh:watch T1059:syscall\n'
              'Types: watch, syscall, all (default)')

    p.add_argument(
        '--service', nargs='+', metavar='SERVICE[:TYPE]', help=common
    )
    p.add_argument(
        '--technique', nargs='+', metavar='TECH_ID[:TYPE]', help=common
    )
    p.add_argument(
        '--tactic', metavar='TACTIC_NAME',
        help='Filter by MITRE ATT&CK Tactic name (e.g., "Execution", "Persistence").'
    )
    p.add_argument(
        '--exclude-noisy', action='store_true',
        help='Exclude rules marked as "noisy" in the JSON data.'
    )
    p.add_argument(
        '--output', default='output/audit.rules', metavar='PATH',
        help='Output file path for the generated audit rules.'
    )
    p.add_argument(
        '--list', choices=['service', 'tactic', 'technique'],
        help='List available services, tactics, or techniques/sub-techniques from the JSON.'
    )
    return p

def main():
    """Main function to run the audit rule generator."""
    parser = create_parser()
    args = parser.parse_args()

    if args.list:
        list_items(args.list)
        return

    if not args.service and not args.technique and not args.tactic:
        parser.print_help()
        print(f"\n{Fore.YELLOW}[!] Please specify at least one filter (--service, --technique, or --tactic) or --list to see available options.")
        return

    # Parse arguments including their optional type filters
    # Call parse_name_type_list for each argument group separately.
    service_filters_parsed = parse_name_type_list(args.service)
    technique_filters_parsed = parse_name_type_list(args.technique)

    generate_rules(
        service_filters=service_filters_parsed,
        technique_filters=technique_filters_parsed,
        output_path=args.output,
        tactic_filter=args.tactic,
        exclude_noisy=args.exclude_noisy
    )

if __name__ == '__main__':
    main()