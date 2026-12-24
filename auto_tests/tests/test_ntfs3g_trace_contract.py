from auto_tests.tools.ntfs3g_trace_contract import has_readonly_norecover_claim


def test_only_explicit_exact_mount_option_claim_is_accepted():
    line = (
        'execve("/usr/bin/mount", ["mount", "-t", "ntfs-3g", "-o", '
        '"ro,norecover", "/owned/loop", "/owned/mount"], 0x0) = 0'
    )
    assert has_readonly_norecover_claim(line, "/owned/loop", "/owned/mount")
    assert not has_readonly_norecover_claim(
        line.replace('"ro,norecover"', '"norecover"'), "/owned/loop", "/owned/mount"
    )
    assert not has_readonly_norecover_claim(
        line.replace('"ro,norecover"', '"ro,rw,norecover"'), "/owned/loop", "/owned/mount"
    )
    assert not has_readonly_norecover_claim(
        line.replace('"-o",', '"-orw", "-o",'), "/owned/loop", "/owned/mount"
    )
    assert not has_readonly_norecover_claim(
        line.replace("= 0", "= -1"), "/owned/loop", "/owned/mount"
    )
    assert not has_readonly_norecover_claim(line, "/foreign/loop", "/owned/mount")


def test_trace_claim_cannot_be_forged_by_substrings_or_truncation():
    line = (
        'execve("/usr/bin/echo", ["echo", "ntfs-3g", "ro,norecover", '
        '"/owned/loop", "/owned/mount"], 0x0) = 0'
    )
    assert not has_readonly_norecover_claim(line, "/owned/loop", "/owned/mount")
    assert not has_readonly_norecover_claim(line[:70], "/owned/loop", "/owned/mount")
