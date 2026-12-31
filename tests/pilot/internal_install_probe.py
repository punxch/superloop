"""One read-only child. The test launcher passes its own pins through stdin."""

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from internal_install import ENV, Staging
from protected_fs import Refused, Volume, require


def inspect():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "interpreter")
    require(all(os.environ.get(k) == v for k, v in ENV.items())
            and os.environ.keys() - ENV.keys() <= {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"},
            "unexpected environment")
    request = json.load(sys.stdin)
    require(set(request) == {"volume", "root", "pin"}, "unexpected launch argument")
    uuid, device, flags = request["volume"]
    disk = Volume(bytes.fromhex(uuid), device, flags)
    image = Staging(Path.cwd(), tuple(request["root"]), disk)
    image.verify(request["pin"])


if __name__ == "__main__":
    try:
        inspect()
    except Refused as error:
        print(str(error))
        sys.exit(2)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(type(error).__name__)
        sys.exit(2)
    print("verified")
