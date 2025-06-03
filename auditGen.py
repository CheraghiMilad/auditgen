import os
import argparse
import yaml
import logging
import re
from typing import List, Optional, Tuple, Dict
import argparse

# -------- Logging Configuration --------
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# -------- Helper Functions --------
def parse_args():
    parser = argparse.ArgumentParser(description="Audit rules generator")
    parser.add_argument('-s', '--service', help='Filter by service')
    parser.add_argument('-t', '--technique', help='Filter by technique')
    parser.add_argument('-st', '--sub_technique', help='Filter by sub-technique')
    parser.add_argument('-ta', '--tactic', help='Filter by tactic')
    parser.add_argument('-o', '--output', default='audit.rules', help='Output file')
    parser.add_argument('--exclude-noisy', action='store_true', help='Exclude noisy rules')
    parser.add_argument('-l', '--list', choices=['services', 'tactics', 'techniques'], help='List available items')
    parser.add_argument('--data-dir', default='data', help='Directory containing yaml files')
    parser.add_argument('--type', choices=['watch', 'syscall', 'all'], default='all', help='Filter rules by type')
    return parser.parse_args()

def parse_filename(filename: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """
    Extract tactic, technique, sub-technique from filename.
    Filename format: TA0003_T1098.004.yml or TA0003_T1098.yml
    Returns (tactic, technique, sub_technique) or None if format is invalid.
    """
    base = os.path.basename(filename)
    if not base.endswith('.yml'):
        return None
    base = base[:-4]  # remove .yml
    parts = base.split('_')
    if len(parts) != 2:
        return None
    tactic = parts[0].upper()
    tech_full = parts[1].upper()
    # split sub-technique if exists
    if '.' in tech_full:
        technique, sub_technique = tech_full.split('.', 1)
        sub_technique = tech_full  # keep full sub-technique string e.g. T1098.004
    else:
        technique = tech_full
        sub_technique = None
    return tactic, technique, sub_technique

def load_yaml(filepath: str) -> Optional[Dict]:
    """
    Load yaml file and return the parsed dictionary.
    Return None if error happens.
    """
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
        return data
    except Exception as e:
        logging.error(f"Failed to load yaml file {filepath}: {e}")
        return None

def matches_filters(
    tactic: str,
    technique: str,
    sub_technique: Optional[str],
    yaml_data: Dict,
    args: argparse.Namespace
) -> bool:
    """
    Check if the yaml file matches all filters.
    """
    # filter tactic
    if args.tactic:
        tac_filter = args.tactic.strip()
        if tac_filter.upper().startswith('TA'):
            if tactic != tac_filter.upper():
                return False
        else:
            display_name = yaml_data.get('display_name', '').lower()
            if tac_filter.lower() not in display_name:
                return False

    # filter technique
    if args.technique:
        if technique != args.technique.upper():
            return False

    # filter sub-technique
    if args.sub_technique:
        if sub_technique is None or sub_technique.upper() != args.sub_technique.upper():
            return False

    # filter service
    if args.service:
        services = yaml_data.get('services', [])
        services_lower = [s.lower() for s in services]
        if args.service.lower() not in services_lower:
            return False

    # exclude noisy
    if args.exclude_noisy:
        if yaml_data.get('noisy', False):
            return False

    return True

def extract_rules(yaml_data: Dict, rule_type: str) -> List[str]:
    """
    Extract rules of the specified type from yaml_data.
    rule_type in ['watch', 'syscall', 'all']
    Returns list of rule lines (strings).
    """
    rules = []
    if rule_type in ('watch', 'all'):
        watch_rules = yaml_data.get('watch_rules', [])
        rules.extend(watch_rules)
    if rule_type in ('syscall', 'all'):
        syscall_rules = yaml_data.get('syscall_rules', [])
        rules.extend(syscall_rules)
    return rules

def list_unique_items(data_dir: str, list_type: str) -> List[str]:
    """
    List unique items of type 'services', 'tactics', or 'techniques' from all yaml files in data_dir.
    """
    unique_set = set()

    for filename in os.listdir(data_dir):
        if not filename.endswith('.yml'):
            continue
        filepath = os.path.join(data_dir, filename)
        parsed = parse_filename(filename)
        if parsed is None:
            continue
        tactic, technique, _ = parsed
        yaml_data = load_yaml(filepath)
        if yaml_data is None:
            continue

        if list_type == 'services':
            services = yaml_data.get('services', [])
            for s in services:
                unique_set.add(s.lower())
        elif list_type == 'tactics':
            unique_set.add(tactic)
        elif list_type == 'techniques':
            unique_set.add(technique)

    return sorted(unique_set)

def process_files(args: argparse.Namespace):
    """
    Process files in data directory, apply filters, and write output file.
    """
    output_path = args.output
    rule_type = 'all'
    if args.type:
        if args.type.lower() in ('watch', 'syscall'):
            rule_type = args.type.lower()

    matched_files_count = 0
    total_rules_written = 0

    try:
        with open(output_path, 'w', encoding='utf-8') as outfile:
            for filename in os.listdir(args.data_dir):
                if not filename.endswith('.yml'):
                    continue
                filepath = os.path.join(args.data_dir, filename)

                parsed = parse_filename(filename)
                if parsed is None:
                    logging.warning(f"Skipping file with invalid name format: {filename}")
                    continue
                tactic, technique, sub_technique = parsed

                yaml_data = load_yaml(filepath)
                if yaml_data is None:
                    continue

                if not matches_filters(tactic, technique, sub_technique, yaml_data, args):
                    continue

                matched_files_count += 1

                # Write comment with filename and extracted tactic, technique, sub-technique
                outfile.write(f"# File: {filename} | Tactic: {tactic} | Technique: {technique} | Sub-technique: {sub_technique or '-'}\n")

                rules = extract_rules(yaml_data, rule_type)
                for rule in rules:
                    outfile.write(rule.strip() + "\n")
                    total_rules_written += 1

                outfile.write("\n")  # blank line between file blocks

        logging.info(f"Processed {matched_files_count} files. Total rules written: {total_rules_written}. Output: {output_path}")

    except Exception as e:
        logging.error(f"Error writing output file {output_path}: {e}")

def main():
    args = parse_args()

    # List services, tactics, or techniques
    if args.list:
        items = list_unique_items(args.data_dir, args.list)
        for item in items:
            print(item)
        return

    # If no list parameter is provided, process files and extract rules
    process_files(args)


if __name__ == "__main__":
    main()
