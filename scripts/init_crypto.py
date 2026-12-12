"""Initialize persistent BSW07 CP-ABE master parameters without overwriting existing keys."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from encryption.cpabe_service import get_cpabe_service


if __name__ == "__main__":
    key_folder = os.environ.get("PRIVSHARE_KEY_FOLDER", "keys")
    group_name = os.environ.get("PRIVSHARE_PAIRING_GROUP", "BN254")
    svc = get_cpabe_service(key_folder=key_folder, pairing_group=group_name)
    print(
        f"BSW07 CP-ABE parameters ready at {svc.param_file} "
        f"(pairing group: {svc.pairing_group_name})"
    )
