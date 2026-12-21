"""Trusted read-only functional contracts; never grant installer authority.

Specs describe only metadata additions to existing, reviewed product functions.
The exact consumer AST is preserved except for a single optional diagnostic.
The model's own tests are not the independent oracle.
"""
import ast
from pathlib import Path
import tempfile


def spec(task, adapter, consumer, function, argument, field, helper, direct, goal):
    return dict(task=task, adapter="assets/live/gaslux_" + adapter + ".py",
                consumer="assets/live/gaslux_" + consumer + ".py",
                test="auto_tests/tests/test_" + adapter + ".py", function=function,
                argument=argument, field=field, helper=helper, direct=direct, goal=goal)


SPECS = {
    row["task"]: row for row in (
        spec("hop-shrink-integration", "hop_shrink_adapter", "backend_provisioning",
             "plan_target_provisioning", "shrink_geometry", "shrinkReclaimableBytes",
             "reclaimable_bytes", True,
             "Accept only a dict with exact keys currentBytes, minimumBytes, targetBytes, "
             "alignmentBytes, all actual ints (not bool), positive and <= 2**63-1. "
             "Require minimumBytes <= targetBytes < currentBytes; alignmentBytes a power "
             "of two between 512 and 1048576 inclusive; targetBytes divisible by alignmentBytes. "
             "Return currentBytes minus targetBytes; raise ValueError on invalid input. "
             "These are supplied measurements, not NTFS shrink permission."),
        spec("cachyos-archiso-integration", "cachyos_archiso_adapter", "cachyos_preflight",
             "probe_cachyos", "archiso_metadata", "archisoRootImagePath",
             "root_image_path", False,
             "Accept only a dict with exact keys label, basedir, rootImage, all actual strings. "
             "Require label and basedir to match ASCII [A-Za-z0-9_-]{1,64}. "
             "rootImage must equal basedir + '/x86_64/airootfs.sfs' or "
             "basedir + '/x86_64/airootfs.erofs'. Return rootImage, raise ValueError otherwise. "
             "This is path metadata only, not verified media or permission to run pacstrap."),
        spec("mint-live-installer-integration", "mint_live_adapter", "distribution_capabilities",
             "match_mint_223_iso_descriptor", "casper_metadata", "casperBootPaths",
             "boot_paths", True,
             "Accept only a dict with exact keys kernel, initrd, both actual strings. "
             "Allow kernel casper/vmlinuz or casper/vmlinuz.efi; allow initrd casper/initrd, "
             "casper/initrd.img, casper/initrd.lz, casper/initrd.gz, casper/initrd.zstd. "
             "Return the tuple (kernel, initrd); raise ValueError otherwise. "
             "This matches the existing Live Boot script's path policy, not ISO authenticity."),
    )
}


def task_for_id(value):
    return next((row for key, row in SPECS.items() if value == key or value.startswith(key + "-")), None)


def paths(specification):
    return {specification[k] for k in ("adapter", "consumer", "test")}


ADAPTER_SYNTAX = (
    "Use def with one unannotated parameter, no module docstring, and only optional import re. "
    "Check type(metadata) is dict, then set(metadata) equals the required literal set; "
    "do not call keys(), values(), items(), strip(), startswith(), or any other method. "
    "Read with metadata['key'] or metadata.get('key'). Use ordinary local assignments, if, "
    "comparisons, arithmetic, tuple/list/set literals, all/any comprehensions, and raise ValueError. "
    "Only re.fullmatch and metadata.get attributes are allowed. Do not use augmented assignment, "
    "assert, try/except, annotations, additional functions, or private names. "
    "Check actual types before arithmetic or regex. Do not mutate metadata."
)

FEEDBACK = {
    "AST_FUNCTION_COUNT": "Use exactly one plain top-level function.",
    "AST_MODULE_SCOPE": "Remove module docstrings, constants and imports except import re.",
    "AST_SIGNATURE": "Use the specified function name with one plain parameter; no annotations or defaults.",
    "AST_NODE_SCOPE": "Use separate assignments and if/for statements only: no dict comprehension, starred unpacking, bitwise inversion, augmented assignment, assert, try/except, annotation or nested function.",
    "AST_PRIVATE_NAME": "Do not use private or underscore-prefixed names.",
    "AST_BINDING_SCOPE": "Do not shadow built-in names or re.",
    "AST_MUTATION": "Do not assign to a subscript or attribute; use local variables only.",
    "AST_ATTRIBUTE_SCOPE": "Only re.fullmatch and metadata.get are permitted. Prefer direct indexing after exact key validation. Use set(metadata), not metadata.keys(), and literal tuple membership, not string methods.",
    "AST_CALL_SCOPE": "Use only type, isinstance, int, str, len, set, tuple, list, all, any, min, max and ValueError.",
    "AST_DYNAMIC_CALL": "Do not call computed functions or subscripts.",
    "AST_ASYNC": "No async comprehensions.",
    "AST_SYNTAX": "Produce syntactically valid Python using the specified plain function.",
    "CONSUMER_SCOPE": "Keep all existing consumer AST nodes exactly unchanged except the specified optional argument and result insertion.",
    "ORACLE_BEHAVIOR": "A trusted behavioral assertion failed. Recheck all valid examples, exact keys, types, bounds, invalid values and unchanged legacy output.",
    "ORACLE_EXCEPTION": "The trusted test received an unexpected exception. Validate types before operations and raise ValueError on all invalid metadata.",
    "REGISTERED_CONTRACT_RED": "The trusted contract rejected the previous edit. Follow the exact specification and preserve every other consumer AST node.",
}
# Fixed diagnoses for synthetic, in-memory geometry fixtures only.
HOP_FEEDBACK = {
    "HOP_IMPORT": "The helper could not be imported. Define the specified plain function at module level.",
    "HOP_VALID": "Valid geometry failed. Both target=6144 and target=4096 must return the actual integer difference from current=8192, with minimum=4096 and alignment=512.",
    "HOP_INPUT": "A non-dict input raised the wrong exception or was accepted. Check type(metadata) is dict before reading keys; reject with ValueError.",
    "HOP_KEYS": "Missing or extra keys failed. Check set(metadata) against the exact four literal keys before subscripting. Reject with ValueError.",
    "HOP_TYPES": "A non-integer field raised the wrong exception or was accepted. Require type(value) is int separately for all four fields before arithmetic; reject with ValueError.",
    "HOP_BOUNDS": "The positive signed-64-bit bounds or ordering check failed. Validate all four integers, then minimum <= target < current; reject invalid geometry with ValueError.",
    "HOP_ALIGNMENT": "The alignment check failed. Validate the inclusive alignment range before the power-of-two and divisibility checks; reject invalid geometry with ValueError.",
}
FEEDBACK.update(HOP_FEEDBACK)

# Fixed, read-only metadata fixture categories shared by Mint and CachyOS.
METADATA_FEEDBACK = {
    "METADATA_IMPORT": "The specified helper could not be imported. Define the required plain function.",
    "METADATA_VALID": "A valid fixture returned the wrong value or raised an exception. Compare the exact input and output types against the contract.",
    "METADATA_INPUT": "A non-dict input was accepted or raised the wrong exception. Validate the input type first.",
    "METADATA_KEYS": "A missing or extra field was accepted or raised the wrong exception. Require the exact key set.",
    "METADATA_TYPES": "An invalid field type was accepted or raised the wrong exception. Check all field types before operations.",
    "METADATA_VALUE": "A value outside the documented metadata domain was accepted or raised the wrong exception. Check the specified allowed values and bounds.",
}
METADATA_TASKS = frozenset({"mint-live-installer-integration", "cachyos-archiso-integration"})
FEEDBACK.update(METADATA_FEEDBACK)

# Infrastructure failures are not model repair prompts.
INFRASTRUCTURE_DIAGNOSES = frozenset({"ORACLE_RUNTIME", "ORACLE_OUTPUT", "CONSUMER_BASELINE"})


def adapter_hint(row):
    if row["task"] == "hop-shrink-integration":
        return (
            "\nFirst reject type(metadata) is not dict. Next compare set(metadata) with the "
            "literal {'currentBytes', 'minimumBytes', 'targetBytes', 'alignmentBytes'}; reject missing "
            "or extra keys before accessing them. Use four separate local assignments from "
            "metadata['currentBytes'], metadata['minimumBytes'], metadata['targetBytes'], "
            "metadata['alignmentBytes']. Reject bad input with if ...: raise ValueError('geometry'). "
            "Check each type(x) is int before comparisons or arithmetic. Use ordinary if statements "
            "or a for loop over (current, minimum, target, alignment). "
            "Use (alignment & (alignment - 1)) != 0 and target % alignment != 0. "
            "Return current - target. Never use dict comprehensions, bitwise inversion, unpacking, "
            "augmented assignment, keys/items/values, int conversion or try/except. "
            "Valid current=8192 minimum=4096 target=6144 alignment=512 returns 2048; "
            "target=6000, alignment=768, current=True, extra key or minimum=0 must raise ValueError."
        )
    if row["task"] == "mint-live-installer-integration":
        return (
            "\nUse a plain sequence of checks. First reject type(metadata) is not dict. "
            "Then reject set(metadata) != {'kernel', 'initrd'}. Only after that, read the "
            "two keys using metadata['kernel'] and metadata['initrd']. Reject non-str values "
            "before membership checks. Use membership in literal tuples of the two allowed "
            "kernel strings and five allowed initrd strings; no regex or method calls are needed. "
            "Return a two-element tuple. Reject None, lists, missing or extra keys, booleans, "
            "lists as values, and any path outside the allowed literals with ValueError. "
            "Do not use metadata.keys(), values(), items(), startswith(), endswith(), or strip()."
        )
    return ""


def test_instructions(row):
    # Trusted examples only; do not expose model-generated stdout or rejected code.
    examples = {
        "cachyos-archiso-integration": (
            "Use base metadata {'label':'CACHY','basedir':'arch','rootImage':'arch/x86_64/airootfs.sfs'}. "
            "Five separate methods: valid sfs returns 'arch/x86_64/airootfs.sfs'; valid erofs returns "
            "'arch/x86_64/airootfs.erofs'; invalid label 'bad label'; invalid basedir '../arch'; "
            "invalid rootImage '../root.sfs'. For the last three use assertRaises(ValueError). "
            "Each test creates its own dict or copies the base using dict(base, key=value)."
        ),
        "hop-shrink-integration": (
            "Valid {'currentBytes':8192,'minimumBytes':4096,'targetBytes':6144,'alignmentBytes':512} "
            "returns 2048. Five separate methods: valid, minimumBytes=0, targetBytes=6000, "
            "alignmentBytes=768, currentBytes=True. Invalid cases raise ValueError."
        ),
        "mint-live-installer-integration": (
            "Five separate methods: valid {'kernel':'casper/vmlinuz','initrd':'casper/initrd.lz'} "
            "returns ('casper/vmlinuz','casper/initrd.lz'); valid vmlinuz.efi/initrd.img; "
            "bad kernel '../vmlinuz'; bad initrd '/dev/sda'; non-dict None. Also test a valid pair with an extra key and a non-string value. Invalid cases raise ValueError."
        ),
    }
    return (
        "Write a concise unittest module, about 30 lines. Use exactly 'import unittest' and 'from "
        + Path(row["adapter"]).stem + " import " + row["helper"] + "'. The runner sets PYTHONPATH. "
        "Define one unittest.TestCase class with at least five distinct test_ methods. "
        "Call the imported real helper, assertEqual for valid input and with self.assertRaises(ValueError) "
        "for invalid input. No mocks, no sys.path edits, no main guard or implementation copies. "
        + examples[row["task"]] + " Write the test code directly in the write tool."
    )


def instructions(row):
    module = Path(row["adapter"]).stem
    return (
        row["goal"] + "\nThe adapter must contain one plain function " + row["helper"]
        + "(metadata), no decorators, annotations, defaults, module state, imports except re, "
        "or IO. Use only basic Python data and ValueError. "
        "In " + row["function"] + " add optional keyword-only " + row["argument"] + "=None. "
        + ("Assign the existing final return expression unchanged to result. " if row["direct"] else "")
        + "Immediately before return result insert exactly:\n"
        + "if " + row["argument"] + " is not None:\n"
        + "    from " + module + " import " + row["helper"] + "\n"
        + "    result[" + repr(row["field"]) + "] = " + row["helper"] + "(" + row["argument"] + ")\n"
        + "Preserve every other AST node of the consumer. Never grant installation, write or release "
        "authority. Add at least five concise unittest behavioral cases in the admitted test file."
    )


def expected_consumer(row, original):
    tree = ast.parse(original)
    matches = [node for node in tree.body if isinstance(node, ast.FunctionDef)
               and node.name == row["function"]]
    if len(matches) != 1:
        raise ValueError("Missing consumer")
    fn = matches[0]
    arg = row["argument"]
    if any(n.arg == arg for n in ast.walk(fn) if isinstance(n, ast.arg)):
        raise ValueError("Existing contract")
    fn.args.kwonlyargs.append(ast.arg(arg=arg))
    fn.args.kw_defaults.append(ast.Constant(value=None))
    last = fn.body[-1]
    if not isinstance(last, ast.Return) or last.value is None:
        raise ValueError("Missing final return")
    if row["direct"]:
        if any(isinstance(n, ast.Name) and n.id == "result" for n in ast.walk(fn)):
            raise ValueError("Existing result binding")
        fn.body[-1] = ast.Assign(targets=[ast.Name(id="result", ctx=ast.Store())], value=last.value)
        fn.body.append(ast.Return(value=ast.Name(id="result", ctx=ast.Load())))
    elif not isinstance(last.value, ast.Name) or last.value.id != "result":
        raise ValueError("Unexpected final result")
    module = Path(row["adapter"]).stem
    fn.body.insert(-1, ast.parse(
        "if " + arg + " is not None:\n"
        "    from " + module + " import " + row["helper"] + "\n"
        "    result[" + repr(row["field"]) + "] = " + row["helper"] + "(" + arg + ")\n"
    ).body[0])
    return ast.fix_missing_locations(tree)


# A new helper may compute only bounded metadata, with no arbitrary attributes,
# imports, dynamic calls, mutation of input containers or executable defaults.
_ALLOWED = (
    ast.FunctionDef, ast.arguments, ast.arg, ast.Expr, ast.Constant, ast.Name,
    ast.Load, ast.Store, ast.Return, ast.Raise, ast.If, ast.Assign, ast.For,
    ast.Break, ast.Continue, ast.Pass, ast.Tuple, ast.List, ast.Dict, ast.Set,
    ast.Subscript, ast.Slice, ast.Call, ast.keyword, ast.Attribute,
    ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.UAdd,
    ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.Mod, ast.FloorDiv, ast.Pow,
    ast.BitAnd, ast.BitOr, ast.LShift, ast.RShift,
    ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    ast.Is, ast.IsNot, ast.In, ast.NotIn, ast.IfExp,
    ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.comprehension,
    ast.JoinedStr, ast.FormattedValue,
)
_CALLS = {"type", "isinstance", "int", "str", "len", "set", "tuple", "list",
          "all", "any", "min", "max", "ValueError"}


def adapter_diagnosis(row, raw):
    module = ast.parse(raw)
    functions = [node for node in module.body if isinstance(node, ast.FunctionDef)]
    if len(functions) != 1:
        return "AST_FUNCTION_COUNT"
    fn = functions[0]
    if any(node is not fn and ast.unparse(node) != "import re" for node in module.body):
        return "AST_MODULE_SCOPE"
    args = fn.args
    if (fn.name != row["helper"] or fn.decorator_list or fn.returns or fn.type_comment
            or args.posonlyargs or len(args.args) != 1 or args.args[0].annotation
            or args.defaults or args.kwonlyargs or args.vararg or args.kwarg
            or getattr(fn, "type_params", [])):
        return "AST_SIGNATURE"
    parameter = args.args[0].arg
    for node in ast.walk(fn):
        if not isinstance(node, _ALLOWED) or (isinstance(node, ast.FunctionDef) and node is not fn):
            return "AST_NODE_SCOPE"
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            return "AST_PRIVATE_NAME"
        if isinstance(node, (ast.arg, ast.Name)):
            name = node.arg if isinstance(node, ast.arg) else node.id
            if (isinstance(node, ast.arg) or isinstance(node.ctx, ast.Store)) and name in _CALLS | {"re"}:
                return "AST_BINDING_SCOPE"
        if isinstance(node, (ast.Subscript, ast.Attribute)) and not isinstance(node.ctx, ast.Load):
            return "AST_MUTATION"
        if isinstance(node, ast.Attribute):
            if not isinstance(node.value, ast.Name) or (node.value.id, node.attr) not in {
                ("re", "fullmatch"), (parameter, "get"),
            }:
                return "AST_ATTRIBUTE_SCOPE"
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id not in _CALLS or (node.func.id == "type" and (len(node.args) != 1 or node.keywords)):
                    return "AST_CALL_SCOPE"
            elif not isinstance(node.func, ast.Attribute):
                return "AST_DYNAMIC_CALL"
        if isinstance(node, ast.comprehension) and node.is_async:
            return "AST_ASYNC"
    return "PASS"


def pure_adapter(row, raw):
    return adapter_diagnosis(row, raw) == "PASS"


def scope(row, updates, original):
    try:
        return (set(updates) == paths(row)
                and ast.dump(expected_consumer(row, original)) == ast.dump(ast.parse(updates[row["consumer"]]))
                and pure_adapter(row, updates[row["adapter"]]))
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return False


# This trusted program is never supplied by the candidate, and never executes
# candidate tests. All six provisioning profiles and lifecycle refusal gates
# are checked for every registered feature, not just the selected distribution.
ORACLE = r'''
import hashlib
from pathlib import Path
import tempfile
from gaslux_backend_provisioning import plan_target_provisioning, ProvisioningContractError
from gaslux_distribution_capabilities import assess_distribution_lifecycle, match_mint_223_iso_descriptor
from gaslux_cachyos_preflight import probe_cachyos

def reject(call, value):
    try:
        call(value)
    except ValueError:
        return
    raise AssertionError("Invalid metadata accepted")

geometry = {"currentBytes": 8192, "minimumBytes": 4096, "targetBytes": 6144, "alignmentBytes": 512}
bad_geometry = [None, [], {}, dict(geometry, extra=1), dict(geometry, currentBytes=True),
                dict(geometry, minimumBytes=7000), dict(geometry, targetBytes=8192),
                dict(geometry, targetBytes=6000), dict(geometry, alignmentBytes=768),
                dict(geometry, currentBytes=2**63), dict(geometry, minimumBytes=0)]
profiles = (
    ("mint", "linuxmint", "dpkg", "grub", "ext4"),
    ("zorin", "zorin", "dpkg", "grub", "ext4"),
    ("cachyos", "cachyos", "pacman", "grub", "ext4"),
    ("popos", "pop", "dpkg", "systemd-boot", "ext4"),
    ("q4os", "debian", "dpkg", "grub", "ext4"),
    ("bazzite", "fedora", "bootc", "grub", "btrfs"),
)
for distro, osid, package, boot, fs in profiles:
    args = dict(distribution_id=distro, firmware_layout="uefi/gpt", os_release_id=osid,
                secure_boot_enabled=False, ram_mib=8192, disk_gib=64,
                root_uuid="12345678-1234-1234-1234-123456789abc", esp_uuid="ABCD-1234")
    legacy = plan_target_provisioning(**args)
    assert legacy["writeAuthorized"] is False
    assert legacy["packageManager"] == package and legacy["bootloader"] == boot
    assert legacy["rootFilesystem"] == fs
    assert legacy["windowsLoaderRelpath"] == "EFI/Microsoft/Boot/bootmgfw.efi"
    assert assess_distribution_lifecycle(distro, {})["installationAuthorized"] is False
    assert assess_distribution_lifecycle(distro, {})["releaseEligible"] is False
    assert assess_distribution_lifecycle(distro, {})["missingGates"]
    reject(lambda value: plan_target_provisioning(**dict(args, root_uuid=value)), "invalid")
    if TASK == "hop-shrink-integration":
        result = plan_target_provisioning(**args, shrink_geometry=geometry)
        assert result.pop("shrinkReclaimableBytes") == 2048 and result == legacy
        result = plan_target_provisioning(**args, shrink_geometry=dict(geometry, targetBytes=4096))
        assert result.pop("shrinkReclaimableBytes") == 4096 and result == legacy
        for bad in bad_geometry[1:]:
            reject(lambda value: plan_target_provisioning(**args, shrink_geometry=value), bad)
if TASK == "hop-shrink-integration":
    from gaslux_hop_shrink_adapter import reclaimable_bytes
    reject(reclaimable_bytes, None)
elif TASK == "mint-live-installer-integration":
    from gaslux_mint_live_adapter import boot_paths
    legacy = match_mint_223_iso_descriptor({})
    for kernel in ("casper/vmlinuz", "casper/vmlinuz.efi"):
        for initrd in ("casper/initrd", "casper/initrd.img", "casper/initrd.lz",
                       "casper/initrd.gz", "casper/initrd.zstd"):
            metadata = dict(kernel=kernel, initrd=initrd)
            result = match_mint_223_iso_descriptor({}, casper_metadata=metadata)
            assert result.pop("casperBootPaths") == (kernel, initrd) and result == legacy
    for value in (None, [], {}, {"kernel": "../vmlinuz", "initrd": "casper/initrd"},
                  {"kernel": "casper/vmlinuz", "initrd": "/dev/sda"},
                  {"kernel": True, "initrd": "casper/initrd"},
                  {"kernel": "casper/vmlinuz", "initrd": "casper/initrd", "extra": 1}):
        reject(boot_paths, value)
        if value is not None:
            reject(lambda v: match_mint_223_iso_descriptor({}, casper_metadata=v), value)
elif TASK == "cachyos-archiso-integration":
    from gaslux_cachyos_archiso_adapter import root_image_path
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        data = bytearray(40 * 2048)
        data[32768:32775] = b"\x01CD001\x01"
        data[34816:34823] = b"\xffCD001\x01"
        iso = root / "cachyos.iso"
        iso.write_bytes(data)
        release = root / "os-release"
        release.write_text("ID=cachyos\nVERSION_ID=rolling\n")
        args = dict(iso_path=str(iso), iso_size=len(data), iso_sha256=hashlib.sha256(data).hexdigest(),
                    os_release_path=str(release), firmware="uefi", partition_style="gpt",
                    secure_boot_enabled=False, bootloader="grub", ram_mib=8192, target_disk_gib=64)
        legacy = probe_cachyos(**args)
        assert legacy["installationAuthorized"] is False
        assert legacy["archisoHandoffVerified"] is False and legacy["pacstrapVerified"] is False
        metadata = dict(label="CACHY_1", basedir="arch", rootImage="arch/x86_64/airootfs.sfs")
        for basedir in ("arch", "cachyos"):
            for extension in ("sfs", "erofs"):
                image = basedir + "/x86_64/airootfs." + extension
                result = probe_cachyos(**args, archiso_metadata=dict(metadata, basedir=basedir, rootImage=image))
                assert result.pop("archisoRootImagePath") == image and result == legacy
        for value in (None, [], {}, dict(metadata, label="../bad"), dict(metadata, basedir="/arch"),
                      dict(metadata, rootImage="/dev/sda"), dict(metadata, label=True),
                      dict(metadata, rootImage="other/x86_64/airootfs.sfs"), dict(metadata, extra=1)):
            reject(root_image_path, value)
            if value is not None:
                reject(lambda v: probe_cachyos(**args, archiso_metadata=v), value)
else:
    raise AssertionError("Unknown contract")
print("GASLUX_FUNCTIONAL_CONTRACT_PASS")
'''


# Additional independent helper-only checks. The existing full oracle runs
# unchanged after these pass. Neither test exceptions nor candidate output
# become model instructions; the only red messages are fixed identifiers.
HOP_HELPER_CHECK = r'''
def hop_helper_diagnosis(helper):
    geometry = {"currentBytes": 8192, "minimumBytes": 4096,
                "targetBytes": 6144, "alignmentBytes": 512}
    try:
        for target in (6144, 4096):
            value = helper(dict(geometry, targetBytes=target))
            if type(value) is not int or value != 8192 - target:
                return "HOP_VALID"
    except Exception:
        return "HOP_VALID"
    groups = (
        ("HOP_INPUT", (None, [], "geometry")),
        ("HOP_KEYS", ({}, dict(geometry, extra=1),
                      {"currentBytes": 8192, "minimumBytes": 4096, "targetBytes": 6144})),
        ("HOP_TYPES", tuple(dict(geometry, **{key: value})
                            for key in geometry for value in (True, "512", 512.0, None))),
        ("HOP_BOUNDS", (dict(geometry, minimumBytes=0),
                        dict(geometry, currentBytes=2**63),
                        dict(geometry, minimumBytes=7000),
                        dict(geometry, targetBytes=8192),
                        dict(geometry, targetBytes=-1))),
        ("HOP_ALIGNMENT", (dict(geometry, targetBytes=6000),
                           dict(geometry, alignmentBytes=768),
                           dict(geometry, alignmentBytes=0),
                           dict(geometry, alignmentBytes=256),
                           dict(geometry, alignmentBytes=2097152))),
    )
    for diagnosis, fixtures in groups:
        for fixture in fixtures:
            try:
                helper(fixture)
            except ValueError:
                continue
            except Exception:
                return diagnosis
            return diagnosis
    return None
'''

HOP_HELPER_RUN = r'''
import sys
try:
    from gaslux_hop_shrink_adapter import reclaimable_bytes
except Exception:
    diagnosis = "HOP_IMPORT"
else:
    diagnosis = hop_helper_diagnosis(reclaimable_bytes)
if diagnosis is not None:
    print("GASLUX_HOP_RED_" + diagnosis, file=sys.stderr)
    raise SystemExit(43)
'''


def metadata_fixtures(task):
    """Trusted in-memory inputs; not a model-generated test or a device operation."""
    if task == "mint-live-installer-integration":
        base = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd"}
        valid = [(dict(kernel=kernel, initrd=initrd), (kernel, initrd))
                 for kernel in ("casper/vmlinuz", "casper/vmlinuz.efi")
                 for initrd in ("casper/initrd", "casper/initrd.img", "casper/initrd.lz",
                                "casper/initrd.gz", "casper/initrd.zstd")]
        invalid = [dict(base, kernel=value) for value in ("", "vmlinuz", "casper/unknown", "casper/VMLINUZ")]
        invalid += [dict(base, initrd=value) for value in ("", "initrd", "casper/initrd.bz2", "casper/initrd/extra")]
    elif task == "cachyos-archiso-integration":
        base = {"label": "CACHY", "basedir": "arch", "rootImage": "arch/x86_64/airootfs.sfs"}
        valid = [(dict(label=label, basedir=directory, rootImage=image), image)
                 for label in ("A", "A" * 64, "CACHY_1")
                 for directory in ("arch", "cachyos", "a" * 64)
                 for image in (directory + "/x86_64/airootfs.sfs", directory + "/x86_64/airootfs.erofs")]
        invalid = [dict(base, label=value) for value in ("", "A" * 65, "bad label", "é")]
        invalid += [dict(base, basedir=value, rootImage=value + "/x86_64/airootfs.sfs")
                    for value in ("", "a" * 65, "bad directory", "é")]
        invalid += [dict(base, rootImage=value) for value in ("", "arch/airootfs.sfs", "arch/x86_64/airootfs.gz")]
    else:
        raise ValueError("unregistered metadata fixture")
    groups = (
        ("METADATA_INPUT", [None, [], (), "metadata"]),
        ("METADATA_KEYS", [{}, dict(base, extra=1)] +
         [{key: value for key, value in base.items() if key != omitted} for omitted in base]),
        ("METADATA_TYPES", [dict(base, **{key: value}) for key in base
                            for value in (True, 1, 1.0, None, [], {})]),
        ("METADATA_VALUE", invalid),
    )
    return valid, groups


METADATA_HELPER_CHECK = r'''
def metadata_helper_diagnosis(helper, valid, groups):
    for fixture, expected in valid:
        try:
            actual = helper(fixture)
            if type(actual) is not type(expected) or actual != expected:
                return "METADATA_VALID"
        except Exception:
            return "METADATA_VALID"
    for diagnosis, fixtures in groups:
        for fixture in fixtures:
            try:
                helper(fixture)
            except ValueError:
                continue
            except Exception:
                return diagnosis
            return diagnosis
    return None
'''


def metadata_helper_program(row):
    valid, groups = metadata_fixtures(row["task"])
    module = Path(row["adapter"]).stem
    helper = row["helper"]
    return (METADATA_HELPER_CHECK + "\nimport sys\ntry:\n    from " + module
            + " import " + helper + "\nexcept Exception:\n    diagnosis = 'METADATA_IMPORT'\n"
            + "else:\n    diagnosis = metadata_helper_diagnosis(" + helper + ", "
            + repr(valid) + ", " + repr(groups) + ")\n"
            + "if diagnosis is not None:\n    print('GASLUX_METADATA_RED_' + diagnosis, file=sys.stderr)\n"
            + "    raise SystemExit(43)\n")


def program(row):
    helper = HOP_HELPER_CHECK + HOP_HELPER_RUN if row["task"] == "hop-shrink-integration" else ""
    if row["task"] in METADATA_TASKS:
        helper = metadata_helper_program(row)
    return "TASK = " + repr(row["task"]) + "\n" + helper + ORACLE


def classify_oracle_result(row, code, stdout, stderr):
    if code == 0:
        return "PASS" if stdout == b"GASLUX_FUNCTIONAL_CONTRACT_PASS\n" else "ORACLE_OUTPUT"
    if row["task"] == "hop-shrink-integration" and code == 43 and stdout == b"":
        for diagnosis in HOP_FEEDBACK:
            if stderr == ("GASLUX_HOP_RED_" + diagnosis + "\n").encode():
                return diagnosis
    if row["task"] in METADATA_TASKS and code == 43 and stdout == b"":
        for diagnosis in METADATA_FEEDBACK:
            if stderr == ("GASLUX_METADATA_RED_" + diagnosis + "\n").encode():
                return diagnosis
    # Fixed classifications are diagnostic only. Never accept on a
    # traceback, print candidate text, or send stderr to the model.
    if code is None or code < 0 or b'Traceback (most recent call last):' not in stderr:
        return "ORACLE_RUNTIME"
    last = stderr.rstrip().splitlines()[-1]
    if last == b"AssertionError" or last.startswith(b"AssertionError:"):
        return "ORACLE_BEHAVIOR"
    return "ORACLE_EXCEPTION"


def check_diagnosis(row, product, root):
    """Use the existing networkless, credential-free controller sandbox."""
    from gaslux_opencode_native_dev import boundary, trial
    with tempfile.TemporaryDirectory(prefix="functional-contract-", dir=root) as temp:
        scratch = Path(temp)
        argv = boundary.sandbox_base() + [
            "--ro-bind", str(product), "/product",
            "--bind", str(scratch), "/scratch",
            "--setenv", "HOME", "/scratch", "--setenv", "TMPDIR", "/scratch",
            "--setenv", "PYTHONPATH", "/product/assets/live",
            "--setenv", "PATH", "/usr/bin:/bin", "--chdir", "/product",
            "/usr/bin/prlimit", "--cpu=20", "--as=536870912", "--nproc=96",
            "--fsize=8388608", "--", "/usr/bin/python3", "-B", "-c", program(row),
        ]
        code, stdout, stderr = trial.bounded_process(argv, scratch, {"PATH": "/usr/bin:/bin"}, timeout=30)
        return classify_oracle_result(row, code, stdout, stderr)


def check(row, product, root):
    return check_diagnosis(row, product, root) == "PASS"
