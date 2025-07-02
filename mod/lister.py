
# mod/lister.py
import os
from typing import List
from mod.file_parser import parse_filename
from mod.yaml_loader import load_yaml

def list_unique_items(data_dir: str, list_type: str) -> List[str]:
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
            for s in yaml_data.get('services', []):
                unique_set.add(s.lower())
        elif list_type == 'tactics':
            unique_set.add(tactic)
        elif list_type == 'techniques':
            unique_set.add(technique)

    return sorted(unique_set)
