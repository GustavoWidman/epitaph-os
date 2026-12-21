import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import snippets as modules

HEAD = "systemConfig='@out@'\n\nexport PATH=@tools@\n\n_status=0\ntrap \"_status=1 _localstatus=\\$?\" ERR\n\n"
FOOT = "# Make this configuration the current configuration.\nln -sfn \"$systemConfig\" /run/current-system\n\nexit $_status\n"
SNIPPET = """#### Activation script snippet {name}:
_localstatus=0
{text}

if (( _localstatus > 0 )); then
  printf "Activation script snippet '%s' failed (%s)\\n" "{name}" "$_localstatus"
fi

"""


class Activation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name in ("etc", "rules", "bin"):
            (self.root / name).mkdir()
        # Nothing runs them. The build only looks at what they are.
        self.tools = self.root / "bin"
        for name in ("bash", "ln", "touch"):
            (self.tools / name).write_text("#!/bin/sh\n")
            (self.tools / name).chmod(0o755)
        for name, text in {"capabilities": "", "template": f"#!{self.tools}/bash\n\n@snippets@\n",
                           "post-boot": f"#! {self.tools}/bash\nexport PATH={self.tools}\ntrue\n"}.items():
            (self.root / name).write_text(text)
        (self.root / "store-paths").write_text(f"{self.tools}\n")

    def build(self, snippets, **changes):
        head = HEAD.replace("@tools@", str(self.tools))
        spec = dict(
            strict=False, stageReasons=[], servicesReport={}, afterBoot=[], anchors=[], homes=[], mountPoints=[],
            stock=False, emptyScript=head + FOOT, template=str(self.root / "template"), firewall="nftables",
            hostResolv=None, postBoot=None, wrappers=None, agenix=None, sh=None, env=None, modprobe=None, firmware=None,
            usersSpec=None, etc=str(self.root / "etc"), capabilities=str(self.root / "capabilities"),
            vendorTmpfiles=str(self.root / "rules"), vendorSysctl=str(self.root / "rules"), sysctl="sysctl",
            runtimeTmpfiles=[], runtimeSysctl=[], architecture="x86-64",
            snippets=[dict(name=name, text=text, native=False, reason="additional snippet",
                           wrapped=head + SNIPPET.format(name=name, text=text) + "\n" + FOOT)
                      for name, text in snippets.items()])
        (self.root / "spec").write_text(json.dumps(spec | changes))
        shutil.rmtree(self.root / "scripts", ignore_errors=True)
        result = subprocess.run(
            [sys.executable, "-B", Path(modules.__file__).with_name("activation.py"),
             "spec", "plan", "report", "scripts", "store-paths", self.tools],
            cwd=self.root, capture_output=True, text=True)
        if result.returncode:
            return result.stderr
        report = [line.split("\t") for line in (self.root / "report").read_text().splitlines()]
        return (json.loads((self.root / "plan").read_text().partition("\n")[2]),
                {name: (tier, reason) for name, tier, reason in report})

    def test_groups(self):
        plan, report = self.build({"first": "touch /run/first", "second": 'echo "$BASH_VERSION"',
                                   "third": "false\necho on"})
        self.assertEqual(plan["steps"][1:], [
            dict(name="first", script="epitaph-activate-0", program="epitaph-activate-0.json"),
            dict(name="second", script="epitaph-activate-1"),
            dict(name="third", script="epitaph-activate-2", program="epitaph-activate-2.json"),
        ])
        # Only what runs in Bash goes to the console.
        self.assertEqual(plan["residual"], ["second"])
        self.assertEqual(report["first"], ("program first", "additional snippet"))
        self.assertEqual(report["second"][0], "Bash second")
        self.assertRegex(report["second"][1], r"^additional snippet\. No program: ")
        scripts = self.root / "scripts"
        for index in (0, 2):
            program = (scripts / f"epitaph-activate-{index}.json").read_text()
            self.assertIn(f'"@out@/epitaph-activate-{index}"', program)
        self.assertFalse((scripts / "epitaph-activate-1.json").exists())

    def test_shared_shell(self):
        plan, _ = self.build({"first": "shared=1", "second": 'echo "$shared"', "third": "true"})
        self.assertEqual([step.get("program") for step in plan["steps"][1:]],
                         ["epitaph-activate-0.json", "epitaph-activate-1.json"])
        plan, report = self.build({"first": "shared=1", "second": 'echo "$shared$BASHPID"', "third": "true"})
        self.assertEqual([step.get("program") for step in plan["steps"][1:]], [None, "epitaph-activate-1.json"])
        self.assertEqual(report["first"][0], "Bash first+second")

    def test_boot_commands(self):
        plan, report = self.build({}, postBoot=str(self.root / "post-boot"))
        self.assertEqual(plan["postBoot"], dict(name="boot.postBootCommands", script=str(self.root / "post-boot"),
                                                program="epitaph-activate-boot-postBootCommands.json"))
        self.assertEqual(report["boot.postBootCommands"][0], "program boot.postBootCommands")

    def test_strict(self):
        plan, _ = self.build({"first": "true"}, strict=True)
        self.assertEqual(plan["residual"], [])
        error = self.build({"first": "true", "second": 'echo "$BASHPID"'}, strict=True)
        self.assertRegex(error, "ValueError: unsupported activation snippets second: .*boot.epitaph.compiled.afterBoot")
        commands = self.root / "post-boot"
        plan, _ = self.build({}, strict=True, postBoot=str(commands))
        self.assertIn("program", plan["postBoot"])
        commands.write_text(commands.read_text() + 'echo "$BASHPID"\n')
        self.assertRegex(self.build({}, strict=True, postBoot=str(commands)),
                         "ValueError: boot.postBootCommands requires Bash: ")
