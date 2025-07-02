# mod/file_parser.py
import os
from typing import Optional, Tuple

def parse_filename(filename: str) -> Optional[Tuple[str, str, Optional[str]]]:
    base = os.path.basename(filename)
    if not base.endswith('.yml'):
        return None
    base = base[:-4]  # remove .yml
    parts = base.split('_')
    if len(parts) != 2:
        return None
    tactic = parts[0].upper()
    tech_full = parts[1].upper()
    if '.' in tech_full:
        technique, sub_technique = tech_full.split('.', 1)
        sub_technique = tech_full
    else:
        technique = tech_full
        sub_technique = None
    return tactic, technique, sub_technique
