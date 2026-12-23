import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import simulation as sim


class VirtualBootTests(unittest.TestCase):
    def setUp(self):
        self.root = dict(path="/dev/a1", disk="/dev/a", device="8:1", type="part",
                         mounts=[], selectable=True, protected=False, os={"id": "ubuntu"},
                         uuid="abc", partuuid="xyz", fs="ext4", size=1024)
        self.disk = dict(self.root, type="disk", path="/dev/a", device="8:0",
                         selectable=False, systems=[{"root": "/dev/a1"}])

    def test_identity_ignores_number_not_device(self):
        self.assertEqual(sim.identity(self.root), sim.identity(dict(self.root, number=7)))
        for key in ("path", "disk", "device", "uuid", "partuuid", "size"):
            self.assertNotEqual(sim.identity(self.root), sim.identity(dict(self.root, **{key: "x"})))

    def test_reject_protected_or_non_device(self):
        for change in ({"protected": True}, {"selectable": False}, {"mounts": ["/"]},
                       {"uuid": ""}, {"fs": "ntfs"}, {"type": "root"}):
            self.assertTrue(sim.reason(dict(self.root, **change)))

    @patch("simulation.reason", return_value="")
    def test_review_entire_disk(self, _):
        rows = [self.disk, self.root]
        self.assertIs(sim.target_disk(self.root, rows), self.disk)
        for change in ({"protected": True}, {"conflict": True}, {"mounts": ["/mnt"]},
                       {"type": "lvm"}):
            sibling = dict(self.root, path="/dev/a2", selectable=False, **change)
            with self.assertRaises(ValueError):
                sim.target_disk(self.root, rows + [sibling])
        self.disk["systems"].append({"root": "/dev/a2"})
        with self.assertRaises(ValueError):
            sim.target_disk(self.root, rows)

    def test_read_only_graph(self):
        args = sim.command(5, 6, "tcg")
        self.assertEqual(args[args.index("-nic")+1], "none")
        self.assertIn("driver=host_device,filename=/dev/fdset/1,node-name=source,read-only=on", args)
        self.assertIn("driver=raw,file=source,node-name=base,read-only=on", args)
        self.assertIn("driver=qcow2,file=delta,backing=base,node-name=trial", args)
        self.assertIn("virtio-blk-pci,drive=trial,id=system,bootindex=1", args)

    def test_boot_evidence(self):
        self.assertEqual(sim.evidence(b"running"), 0)
        self.assertGreater(sim.evidence(b"ubuntu login:"), sim.evidence(b"systemd[1]"))
        self.assertGreater(sim.evidence(b"emergency mode\n login:"), sim.evidence(b" login:"))

    @patch("builtins.input", return_value="n")
    @patch("simulation.launch")
    @patch("simulation.subprocess.call")
    def test_decline(self, call, launch, _):
        with patch("builtins.print"):
            self.assertEqual(sim.simulate(self.root, None), "0")
        launch.assert_not_called()
        call.assert_not_called()

    def test_console_command_keeps_isolation(self):
        args = sim.console_command(7, 8, "tcg")
        self.assertEqual(args[args.index("-nic") + 1], "none")
        self.assertEqual(args[args.index("-display") + 1], "none")
        self.assertEqual(args[args.index("-monitor") + 1], "none")
        self.assertEqual(args[args.index("-serial") + 1], "stdio")
        self.assertNotIn("-qmp", args)
        self.assertIn("driver=host_device,filename=/dev/fdset/1,node-name=source,read-only=on", args)
        self.assertIn("driver=qcow2,file=delta,backing=base,node-name=trial", args)
