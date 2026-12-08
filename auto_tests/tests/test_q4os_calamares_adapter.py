import unittest
from gaslux_q4os_calamares_adapter import root_uuid, ProbeRefusal


class TestQ4OSCalamaresAdapter(unittest.TestCase):
    """Test suite for the q4os_calamares_adapter module."""

    def test_valid_root_returns_uuid(self):
        """Verify that a valid root partition returns its UUID."""
        partitions = [
            {
                "mountPoint": "/",
                "uuid": "12345678-1234-1234-1234-123456789abc"
            }
        ]
        result = root_uuid(partitions)
        self.assertEqual(result, "12345678-1234-1234-1234-123456789abc")

    def test_empty_list_raises_probe_refusal(self):
        """Verify that an empty list raises ProbeRefusal."""
        partitions = []
        with self.assertRaises(ProbeRefusal):
            root_uuid(partitions)

    def test_duplicate_root_raises_probe_refusal(self):
        """Verify that duplicate root entries raise ProbeRefusal."""
        partitions = [
            {
                "mountPoint": "/",
                "uuid": "12345678-1234-1234-1234-123456789abc"
            },
            {
                "mountPoint": "/",
                "uuid": "87654321-4321-4321-4321-cba987654321"
            }
        ]
        with self.assertRaises(ProbeRefusal):
            root_uuid(partitions)

    def test_invalid_uuid_raises_probe_refusal(self):
        """Verify that an invalid UUID raises ProbeRefusal."""
        partitions = [
            {
                "mountPoint": "/",
                "uuid": "not-a-valid-uuid"
            }
        ]
        with self.assertRaises(ProbeRefusal):
            root_uuid(partitions)

    def test_non_list_input_raises_probe_refusal(self):
        """Verify that non-list input raises ProbeRefusal."""
        with self.assertRaises(ProbeRefusal):
            root_uuid("not a list")


if __name__ == "__main__":
    unittest.main()
