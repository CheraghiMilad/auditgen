from pykwalify.core import Core
import sys

def validate(schema_path, yaml_path):
    try:
        core = Core(source_file=yaml_path, schema_files=[schema_path])
        core.validate()
        print(f"[✓] '{yaml_path}' is valid.")
    except Exception as e:
        print(f"[✗] '{yaml_path}' is NOT valid.\nError: {e}")

if __name__ == "__main__":
    # استفاده: python validate.py schema.yml sample.yml
    if len(sys.argv) != 3:
        print("Usage: python validate.py schema.yml file_to_validate.yml")
        sys.exit(1)

    schema = sys.argv[1]
    yaml_file = sys.argv[2]
    validate(schema, yaml_file)
