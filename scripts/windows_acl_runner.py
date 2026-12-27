"""Decide Windows access checks and parse SDDL with Samba's own implementation.

    /usr/bin/python3 -I scripts/windows_acl_runner.py specs.json > results.json

Run with the system Python that has Samba's bindings (Ubuntu/Debian: `python3-samba`), not
the project venv. Uses `samba.security.access_check` (libcli/security/access_check.c, Samba's
implementation of the Windows access-check algorithm) and Samba's SDDL parser/encoder.

Input: {"domain": SID, "access": [{id, sddl | null_dacl+owner, sids, privs, desired}],
        "parse": [{id, sddl}], "render": [mask, ...]}
Output: {"samba": version, "access": {id: {granted, status}}, "parse": {id: {...}},
         "render": {mask: sddl rights}}
"""

import json
import sys

import samba  # type: ignore[import-not-found]
from samba import NTSTATUSError
from samba import security as pysec
from samba.dcerpc import security  # type: ignore[import-not-found]


def main() -> None:
    spec = json.load(open(sys.argv[1], encoding="utf-8"))
    dom = security.dom_sid(spec["domain"])
    out = {"samba": samba.version, "access": {}, "parse": {}, "render": {}}
    for a in spec["access"]:
        if a.get("null_dacl"):
            sd = security.descriptor.from_sddl(f"O:{a['owner']}G:SY", dom)
            sd.type |= security.SEC_DESC_DACL_PRESENT  # DACL present, but NULL
            assert sd.dacl is None
        else:
            sd = security.descriptor.from_sddl(a["sddl"], dom)
        tok = security.token()
        tok.sids = [security.dom_sid(s) for s in a["sids"]]
        tok.num_sids = len(a["sids"])
        mask = 0
        for p in a.get("privs", []):
            mask |= getattr(security, p)
        tok.privilege_mask = mask
        try:
            out["access"][a["id"]] = {"granted": pysec.access_check(sd, tok, a["desired"]),
                                      "status": None}
        except NTSTATUSError as e:
            out["access"][a["id"]] = {"granted": None, "status": f"0x{e.args[0] & 0xFFFFFFFF:08X}"}
    for p in spec["parse"]:
        sd = security.descriptor.from_sddl(p["sddl"], dom)

        def aces(acl):
            return [[a.type, a.flags, a.access_mask, str(a.trustee)] for a in acl.aces] if acl else []

        out["parse"][p["id"]] = {"control": sd.type, "dacl": aces(sd.dacl), "sacl": aces(sd.sacl),
                                 "owner": str(sd.owner_sid) if sd.owner_sid else None,
                                 "as_sddl": sd.as_sddl(dom)}
    for m in spec["render"]:
        sddl = security.descriptor.from_sddl(f"D:(A;;0x{m:x};;;WD)", dom).as_sddl(dom)
        out["render"][str(m)] = sddl.split(";")[2]
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
