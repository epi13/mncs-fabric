import unittest
from pathlib import Path
from unittest.mock import patch

from mncs_fabric.cli import main


class AdminFleetReads(unittest.TestCase):
    def test_operator_reads_use_live_controller_without_local_fallback(self):
        row = {"worker_id": "test-id", "availability": "AVAILABLE"}
        for args, expected in [
            (["list"], {"outcome": "PASS", "workers": [row]}),
            (["status", "test-id"], row),
        ]:
            with self.subTest(args=args), patch("mncs_fabric.cli.FabricAdminClient.connect") as connect, patch("mncs_fabric.cli.LifecycleStore") as local, patch("mncs_fabric.cli.write_json") as output:
                admin = connect.return_value
                admin.fleet.return_value = [row]
                admin.fleet_status.return_value = row
                self.assertEqual(main(["fleet", *args, "--admin-socket", "operator.sock"]), 0)
                connect.assert_called_once_with(Path("operator.sock"))
                local.assert_not_called()
                output.assert_called_once_with(None, expected)
                if args[0] == "status":
                    admin.fleet_status.assert_called_once_with("test-id")
                else:
                    admin.fleet.assert_called_once_with()

    def test_ambiguous_socket_selection_is_rejected(self):
        for args in (["list"], ["status", "test-id"]):
            with self.subTest(args=args), self.assertRaises(SystemExit):
                main(["fleet", *args, "--socket", "consumer.sock", "--admin-socket", "operator.sock"])
