
# mod/processor.py
import os
import logging
from mod.file_parser import parse_filename
from mod.yaml_loader import load_yaml
from mod.filters import matches_filters
from mod.rule_extractor import extract_rules


def process_files(args):
    output_path = args.output
    rule_type = args.type if args.type in ('watch', 'syscall') else 'all'
    matched_files_count = 0
    total_rules_written = 0


    logging.info("🎯 Generating audit rules...")
    logging.info(f"📁 Output file: {output_path}")
    logging.info("📌 Filters applied:")
    if args.tactic: logging.info(f"    └── Tactic: {args.tactic}")
    if args.technique: logging.info(f"    └── Technique: {args.technique}")
    if args.sub_technique: logging.info(f"    └── Sub-technique: {args.sub_technique}")
    if args.service: logging.info(f"    └── Service: {args.service}")
    if args.exclude_noisy: logging.info("    └── Noisy rules: excluded")
    logging.info(f"    └── Type: {rule_type}")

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
                outfile.write(f"# File: {filename} | Tactic: {tactic} | Technique: {technique} | Sub-technique: {sub_technique or '-'}\n")

                rules = extract_rules(yaml_data, rule_type)
                for rule in rules:
                    outfile.write(rule.strip() + "\n")
                    total_rules_written += 1

                outfile.write("\n")

        logging.info(f"Processed {matched_files_count} files. Total rules written: {total_rules_written}. Output: {output_path}")

    except Exception as e:
        logging.error(f"Error writing output file {output_path}: {e}")


    logging.info(f"📄 Matched files: {matched_files_count}")
    logging.info(f"✅ Rules written: {total_rules_written}")
    logging.info(f"📂 Output saved to: {os.path.abspath(output_path)}")
