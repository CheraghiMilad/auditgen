# mod/yaml_loader.py
import yaml
import logging
from typing import Optional, Dict

def load_yaml(filepath: str) -> Optional[Dict]:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except Exception as e:
        logging.error(f"Failed to load yaml file {filepath}: {e}")
        return None
