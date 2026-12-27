from pathlib import Path
from threading import Lock
from unittest import TestCase
from unittest.mock import Mock

from mncs_fabric.controller_service import ControllerService
from mncs_fabric.errors import ProtocolError


class MixedDispatchTests(TestCase):
    def setUp(self):
        service = self.service = object.__new__(ControllerService)
        service._rendezvous_server = Mock()
        service._rendezvous = Mock()
        service._worker_client = Mock(remote_configs={"target": object()})
        service._revoked_worker_ids = Mock(return_value=set())
        service._consumer_bundle_lock = Lock()
        service._consumer_bundle_cache = Mock()
        service._consumer_bundle_cache.root_for.return_value = Path("cache/root")
        self.row = dict(worker_id="target", membership_status="ENROLLED",
                        availability="UNAVAILABLE", observation_source="controller-owned-rendezvous")
        service._rendezvous.states.return_value = [self.row]
        self.args = dict(worker_id="target", plan={}, manifest={},
                         execution_bundle_reference=dict(bundle_identity="b", archive_identity="a"))

    def test_registered_target_without_session_uses_direct_once(self):
        self.service._execute_dispatch_arguments(self.args)
        self.service._rendezvous.dispatch.assert_not_called()
        direct = self.service._worker_client.execute
        direct.assert_called_once()
        self.assertEqual(direct.call_args.kwargs["worker_id"], "target")

    def test_no_retry_or_alternate_worker_after_session_failure(self):
        self.row.update(availability="AVAILABLE", session_id="live")
        self.service._rendezvous.dispatch.side_effect = ProtocolError("lost reply")
        with self.assertRaises(ProtocolError):
            self.service._execute_dispatch_arguments(self.args)
        self.service._worker_client.execute.assert_not_called()

    def test_revocation_precedes_both_routes(self):
        self.service._revoked_worker_ids.return_value = {"target"}
        with self.assertRaises(ProtocolError):
            self.service._execute_dispatch_arguments(self.args)
        self.service._worker_client.execute.assert_not_called()
        self.service._rendezvous.dispatch.assert_not_called()

    def test_unspecified_or_unknown_presence_does_not_enable_direct(self):
        for worker in (None, "other", "target"):
            self.row.update(availability="UNKNOWN")
            self.service._execute_dispatch_arguments(dict(self.args, worker_id=worker))
        self.service._worker_client.execute.assert_not_called()

    def test_membership_before_backend_startup_is_unknown(self):
        self.service.lifecycle = Mock()
        self.service.lifecycle.memberships.return_value = [
            {"worker_id": "target", "membership_status": "ENROLLED"}
        ]
        row, = self.service._apply_membership_precedence([])
        self.assertEqual(row["availability"], "UNKNOWN")
        self.assertFalse(row["available"])
