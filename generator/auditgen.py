import argparse
import json
from colorama import Fore, Style, init

# Initialize colorama for colored console output with auto reset
init(autoreset=True)

# Path to the unified JSON rules file
UNIFIED_RULES_FILE = 'data/unified_audit_rules.json'  # Path to the unified JSON file


def load_json_rules(file_path):
    """Load JSON data from a file and handle errors gracefully."""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            # If JSON structure changes, adapt here, e.g.:
            # return data.get('rules', data)
            return data
    except FileNotFoundError:
        print(f"{Fore.RED}[Error] File not found: {file_path}")
    except json.JSONDecodeError:
        print(f"{Fore.RED}[Error] Invalid JSON format in {file_path}")
    except Exception as e:
        print(f"{Fore.RED}[Error] Unexpected error loading {file_path}: {e}")
    return {}


def parse_name_type_list(arg_list):
    """
    Parse list of arguments with optional type filters.
    Example input: ["ssh:watch", "T1059:syscall"]
    Returns list of tuples: [(name, type_filter), ...]
    """
    valid_types = {'watch', 'syscall', 'all'}
    parsed_items = []

    if not arg_list:
        return []

    for item in arg_list:
        name, rule_type = item, 'all'  # Default filter type is 'all'
        if ':' in item:
            name_part, type_part = item.split(':', 1)
            type_part = type_part.lower()
            if type_part not in valid_types:
                print(f"{Fore.YELLOW}[!] Warning: Unknown filter type '{type_part}' for '{name_part}', defaulting to 'all'")
            else:
                rule_type = type_part
            name = name_part
        parsed_items.append((name, rule_type))

    return parsed_items


def applies_rule_type_filter(rule_string, rule_type_filter):
    """
    Check if the rule string matches the requested type filter:
    - 'watch' means rules starting with '-w'
    - 'syscall' means rules starting with '-a'
    - 'all' means no filtering
    """
    if rule_type_filter == 'all':
        return True

    line = rule_string.strip()
    if rule_type_filter == 'watch':
        return line.startswith('-w')
    if rule_type_filter == 'syscall':
        return line.startswith('-a')

    return False


def get_filtered_rules(unified_data, tactic_filter=None, technique_filters=None, service_filters=None, exclude_noisy=False):
    matched_rules = []
    if not unified_data:
        return []

    tactic_filter_lower = tactic_filter.lower() if tactic_filter else None
    tech_id_to_type = {tech: t for tech, t in technique_filters} if technique_filters else {}
    service_name_to_type = {svc: t for svc, t in service_filters} if service_filters else {}

    for tactic_key, tactic_data in unified_data.items():
        current_tactic_name = tactic_key.split('_', 1)[-1]

        if tactic_filter_lower and current_tactic_name.lower() != tactic_filter_lower:
            continue

        for tech_id, tech_obj in tactic_data.get('techniques', {}).items():
            # تعیین کنید که آیا این تکنیک یا ساب‌تکنیک باید آورده شود
            # اگر فیلتر تکنیک‌ها تعریف شده است
            if technique_filters:
                # اگر این تکنیک صریحا در فیلتر است
                if tech_id in tech_id_to_type:
                    # نمایش همه رول‌های تکنیک اصلی به اضافه همه رول‌های تمام ساب‌تکنیک‌هایش
                    tech_type_filter = tech_id_to_type[tech_id]

                    # رول‌های تکنیک اصلی
                    for rule_obj in tech_obj.get('rules', []):
                        if exclude_noisy and rule_obj.get('noisy', False):
                            continue
                        if tech_type_filter and not applies_rule_type_filter(rule_obj.get('rule_string', ''), tech_type_filter):
                            continue
                        if service_name_to_type:
                            rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                            service_match = False
                            for svc_name, svc_type in service_name_to_type.items():
                                if svc_name.lower() in rule_services_lower:
                                    if applies_rule_type_filter(rule_obj.get('rule_string', ''), svc_type):
                                        service_match = True
                                        break
                            if not service_match:
                                continue
                        matched_rules.append(rule_obj)

                    # همه رول‌های ساب‌تکنیک‌ها (بدون توجه به فیلتر روی ساب‌تکنیک‌ها)
                    for sub_tech_id, sub_tech_obj in tech_obj.get('subtechniques', {}).items():
                        for rule_obj in sub_tech_obj.get('rules', []):
                            if exclude_noisy and rule_obj.get('noisy', False):
                                continue
                            # روی رول‌های ساب‌تکنیک نوع فیلتر تکنیک اصلی را اعمال می‌کنیم
                            if tech_type_filter and not applies_rule_type_filter(rule_obj.get('rule_string', ''), tech_type_filter):
                                continue
                            if service_name_to_type:
                                rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                                service_match = False
                                for svc_name, svc_type in service_name_to_type.items():
                                    if svc_name.lower() in rule_services_lower:
                                        if applies_rule_type_filter(rule_obj.get('rule_string', ''), svc_type):
                                            service_match = True
                                            break
                                if not service_match:
                                    continue
                            matched_rules.append(rule_obj)

                # اگر این یک ساب‌تکنیک است، فقط رول‌های خودش را بیار
                elif any(subtech == tech_id for subtech in tech_id_to_type):
                    # فیلتر نوع مربوط به ساب‌تکنیک
                    sub_tech_type_filter = tech_id_to_type.get(tech_id)

                    # چون این یک تکنیک اصلی نیست بلکه ساب‌تکنیک است، باید فقط رول‌های خودش را بیاوریم
                    # اما این کد اینجا است برای تکنیک، پس رد می‌کنیم چون ساب‌تکنیک باید جایی دیگر باشد
                    continue
                else:
                    # اگر تکنیک یا ساب‌تکنیک در فیلتر نبود، رد کن
                    continue
            else:
                # اگر هیچ فیلتر تکنیکی نبود، همه رول‌ها را بیاور
                for rule_obj in tech_obj.get('rules', []):
                    if exclude_noisy and rule_obj.get('noisy', False):
                        continue
                    if service_name_to_type:
                        rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                        service_match = False
                        for svc_name, svc_type in service_name_to_type.items():
                            if svc_name.lower() in rule_services_lower:
                                if applies_rule_type_filter(rule_obj.get('rule_string', ''), svc_type):
                                    service_match = True
                                    break
                        if not service_match:
                            continue
                    matched_rules.append(rule_obj)

                for sub_tech_id, sub_tech_obj in tech_obj.get('subtechniques', {}).items():
                    for rule_obj in sub_tech_obj.get('rules', []):
                        if exclude_noisy and rule_obj.get('noisy', False):
                            continue
                        if service_name_to_type:
                            rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                            service_match = False
                            for svc_name, svc_type in service_name_to_type.items():
                                if svc_name.lower() in rule_services_lower:
                                    if applies_rule_type_filter(rule_obj.get('rule_string', ''), svc_type):
                                        service_match = True
                                        break
                            if not service_match:
                                continue
                        matched_rules.append(rule_obj)

        # اینجا بررسی ساب‌تکنیک‌های خارج از تکنیک اصلی (در صورت وجود) -- احتمالاً نیاز نداریم چون ساب‌تکنیک‌ها داخل تکنیک‌ها هستند

        # ولی اگر فیلتر روی ساب‌تکنیک بود که تکنیکش را شامل نمی‌شود، پس فقط رول‌های ساب‌تکنیک را بیاور
        # این رو پایین‌تر می‌آورم برای خوانایی بهتر

    # --- اضافه کردن بخشی برای ساب‌تکنیک‌ها که در تکنیک‌ها نیستند (اما در داده‌ها نیستند، ولی امن است اضافه کنیم) ---
    if technique_filters:
        for tactic_key, tactic_data in unified_data.items():
            for tech_id, tech_obj in tactic_data.get('techniques', {}).items():
                for sub_tech_id, sub_tech_obj in tech_obj.get('subtechniques', {}).items():
                    if sub_tech_id in tech_id_to_type:
                        # فقط رول‌های ساب‌تکنیک خاص را بیاور
                        sub_tech_type_filter = tech_id_to_type[sub_tech_id]

                        for rule_obj in sub_tech_obj.get('rules', []):
                            if exclude_noisy and rule_obj.get('noisy', False):
                                continue
                            if sub_tech_type_filter and not applies_rule_type_filter(rule_obj.get('rule_string', ''), sub_tech_type_filter):
                                continue
                            if service_name_to_type:
                                rule_services_lower = [s.lower() for s in rule_obj.get('services', [])]
                                service_match = False
                                for svc_name, svc_type in service_name_to_type.items():
                                    if svc_name.lower() in rule_services_lower:
                                        if applies_rule_type_filter(rule_obj.get('rule_string', ''), svc_type):
                                            service_match = True
                                            break
                                if not service_match:
                                    continue
                            matched_rules.append(rule_obj)

    return matched_rules


def list_items(list_type):
    """List available services, tactics, or techniques from the unified rules."""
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
            print(f" - {tactic_key.split('_', 1)[-1]}")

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
    """Generate audit rules from unified JSON data and write them to output file."""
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
        print(f"{Fore.YELLOW}[!] No matching rules found for the given filters.")
        return

    try:
        with open(output_path, 'w', encoding='utf-8') as out_file:
            for rule in matched_rules:
                rule_string = rule.get('rule_string', '').strip()
                if rule_string:
                    out_file.write(rule_string + '\n')
        print(f"{Fore.GREEN}[Success] Rules written to: {output_path}\n")
    except Exception as e:
        print(f"{Fore.RED}[Error] Could not write to {output_path}: {e}")


def main():
    parser = argparse.ArgumentParser(
        description='Generate audit rules from unified_audit_rules.json with advanced filtering options.'
    )
    parser.add_argument('-s', '--service', nargs='*',
                        help='Filter rules by service names with optional type filter (e.g., ssh:watch)')
    parser.add_argument('-t', '--technique', nargs='*',
                        help='Filter rules by technique IDs with optional type filter (e.g., T1059:syscall)')
    parser.add_argument('-T', '--tactic',
                        help='Filter rules by tactic name (e.g., Execution)')
    parser.add_argument('-o', '--output', default='audit.rules',
                        help='Output filename for generated rules')
    parser.add_argument('--exclude-noisy', action='store_true',
                        help='Exclude noisy rules')
    parser.add_argument('-l', '--list', choices=['service', 'tactic', 'technique'],
                        help='List available services, tactics, or techniques')

    args = parser.parse_args()

    if args.list:
        list_items(args.list)
        return

    service_filters = parse_name_type_list(args.service) if args.service else None
    technique_filters = parse_name_type_list(args.technique) if args.technique else None
    tactic_filter = args.tactic

    generate_rules(service_filters, technique_filters, args.output, tactic_filter=tactic_filter, exclude_noisy=args.exclude_noisy)


if __name__ == '__main__':
    main()
