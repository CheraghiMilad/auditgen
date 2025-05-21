import argparse
import json
import os
from colorama import Fore, Style, init

# Initialize colorama for colored output
init(autoreset=True)

# Define the path to the unified JSON file
UNIFIED_RULES_FILE = 'data/unified_audit_rules.json'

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

# --- New Filtering Logic ---

def get_filtered_rules(unified_data, tactic_filter=None, technique_ids=None, subtechnique_ids=None, service_names=None, exclude_noisy=False):
    """
    Traverses the unified JSON data to collect rules based on provided filters.

    Args:
        unified_data (dict): The loaded unified audit rules JSON data.
        tactic_filter (str, optional): Filter by MITRE ATT&CK Tactic name (e.g., "Execution").
        technique_ids (list, optional): List of MITRE ATT&CK Technique IDs (e.g., ["T1059"]).
        subtechnique_ids (list, optional): List of MITRE ATT&CK Sub-Technique IDs (e.g., ["T1059.001"]).
        service_names (list, optional): List of service names (e.g., ["ssh", "cron"]).
        exclude_noisy (bool): If True, exclude rules marked as "noisy".

    Returns:
        list: A list of rule dictionaries matching the criteria.
    """
    matched_rules = []

    if not unified_data:
        return []

    # Normalize input filters to lowercase for case-insensitive matching
    tactic_filter_lower = tactic_filter.lower() if tactic_filter else None
    service_names_lower = [s.lower() for s in service_names] if service_names else None

    for tactic_full_key, tactic_data in unified_data.items():
        # Extract the tactic name from the key (e.g., "Tactic_Execution" -> "Execution")
        current_tactic_name = tactic_full_key.split('_', 1)[-1]

        # Apply tactic filter
        if tactic_filter_lower and current_tactic_name.lower() != tactic_filter_lower:
            continue

        for tech_id, tech_obj in tactic_data.get('techniques', {}).items():
            # Apply technique ID filter
            if technique_ids and tech_id not in technique_ids:
                continue

            # Process rules directly under the technique
            for rule_obj in tech_obj.get('rules', []):
                if exclude_noisy and rule_obj.get('noisy', False):
                    continue
                if service_names_lower:
                    rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                    if not any(service in rule_services_lower for service in service_names_lower):
                        continue
                matched_rules.append(rule_obj)
                print(f"{Fore.GREEN}[+] Added rule for technique {tech_id}: {rule_obj.get('description', 'No description')}")


            # Process sub-techniques
            for sub_tech_id, sub_tech_obj in tech_obj.get('subtechniques', {}).items():
                # Apply sub-technique ID filter
                if subtechnique_ids and sub_tech_id not in subtechnique_ids:
                    continue

                for rule_obj in sub_tech_obj.get('rules', []):
                    if exclude_noisy and rule_obj.get('noisy', False):
                        continue
                    if service_names_lower:
                        rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                        if not any(service in rule_services_lower for service in service_names_lower):
                            continue
                    matched_rules.append(rule_obj)
                    print(f"{Fore.GREEN}[+] Added rule for sub-technique {sub_tech_id}: {rule_obj.get('description', 'No description')}")

    return matched_rules

def parse_args_to_lists(arg_list):
    """Parses a list of arguments, handling potential sub-technique notation."""
    if not arg_list:
        return None, None # Return None for both technique and sub-technique lists

    techniques = []
    subtechniques = []
    for item in arg_list:
        if '.' in item:
            subtechniques.append(item)
        else:
            techniques.append(item)
    return techniques if techniques else None, subtechniques if subtechniques else None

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


def generate_rules(service_names, technique_ids, subtechnique_ids, output_path, tactic_filter=None, exclude_noisy=False):
    """
    Generates the audit rules file based on the selected criteria.
    """
    unified_data = load_json_rules(UNIFIED_RULES_FILE)
    if not unified_data:
        return

    print(f"{Fore.CYAN}\n[ Generating Rules ]")
    print(f"  Tactic Filter: {tactic_filter if tactic_filter else 'None'}")
    print(f"  Technique IDs: {technique_ids if technique_ids else 'All'}")
    print(f"  Sub-Technique IDs: {subtechnique_ids if subtechnique_ids else 'All'}")
    print(f"  Service Names: {service_names if service_names else 'All'}")
    print(f"  Exclude Noisy: {exclude_noisy}")


    matched_rules = get_filtered_rules(
        unified_data,
        tactic_filter=tactic_filter,
        technique_ids=technique_ids,
        subtechnique_ids=subtechnique_ids,
        service_names=service_names,
        exclude_noisy=exclude_noisy
    )

    if not matched_rules:
        print(f"{Fore.YELLOW}\n[!] No matching rules found with the specified filters. Output file will not be created.")
        return

    # Remove duplicates if any (e.g., same rule referenced by multiple services/techniques)
    unique_rules = {}
    for rule in matched_rules:
        # Use rule_string as key, assuming it uniquely identifies the rule content
        # You might also consider 'id' if you ensure rules have unique IDs
        unique_rules[rule['rule_string']] = rule

    final_rules_to_write = list(unique_rules.values())

    os.makedirs(os.path.dirname(output_path) or '.', exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("# Generated Audit Rules\n\n")
        for rule in final_rules_to_write:
            desc = rule.get('description', '')
            if desc:
                f.write(f"# {desc}\n")
            f.write(rule['rule_string'] + "\n\n") # Add extra newline for readability
    print(f"{Fore.MAGENTA}\nRules written to: {os.path.abspath(output_path)}")

def create_parser():
    """Creates the argument parser for the CLI."""
    p = argparse.ArgumentParser(
        prog='auditgen.py',
        description='Auditd Rule Generator CLI for MITRE ATT&CK and Service-Specific Rules.'
    )
    p.add_argument(
        '--service', nargs='+', metavar='SERVICE_NAME',
        help='List of service names to filter by (e.g., "ssh", "cron", "apache2").'
    )
    p.add_argument(
        '--technique', nargs='+', metavar='TECH_ID',
        help='List of MITRE ATT&CK Technique or Sub-Technique IDs (e.g., "T1059", "T1059.001").'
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

    # Parse techniques and sub-techniques from the --technique argument
    tech_ids_filter, sub_tech_ids_filter = parse_args_to_lists(args.technique)

    generate_rules(
        service_names=args.service,
        technique_ids=tech_ids_filter,
        subtechnique_ids=sub_tech_ids_filter,
        output_path=args.output,
        tactic_filter=args.tactic,
        exclude_noisy=args.exclude_noisy
    )

if __name__ == '__main__':
    main()