"""Lower redirects of the shell, and of the commands it starts."""

import re

from job_script import Keep
from service_flow import Flow
from service_words import mutates, reads


class Redirects(Flow):
    """A shell expands and applies one redirect after the other. It undoes
    them after a builtin or compound command, which `saved` counts, and
    leaves those of a child process and of exec in place.
    """

    # The current command runs in a child, so any number is free.
    forked = False
    # The current command is a builtin which starts no process.
    alone = False
    saved = 0

    def isolated(self, *args, **options):
        previous = self.forked, self.alone, self.deferred
        self.forked = self.alone = self.deferred = False
        body = super().isolated(*args, **options)
        self.forked, self.alone, self.deferred = previous
        return body

    def special(self, word, target):
        # A script that names one of these directories elsewhere can put
        # the whole path in a variable.
        return super().special(word, target) or not isinstance(target, str) and any(
            re.search(rb"/dev/(tcp|udp)\b", text) for text in (self.script, self.text))

    def duplicate(self, op, fd, target):
        # The target may be a dash.
        if fd < 3 and not (self.forked or self.alone):
            raise Keep("closed standard descriptor")
        return [[op, fd, target]]

    def redirect(self, redirect):
        previous = self.snapshot, self.deferred
        # The interpreter reports an unset name in a target when it gets
        # there. A copy is only needed if the target itself changes it.
        self.snapshot, self.deferred = mutates(redirect), True
        try:
            result = super().redirect(redirect)
        finally:
            self.snapshot, self.deferred = previous
        if not self.forked:
            if not self.alone and any(step[1] < 3 and step[2] == "-" for step in result):
                # Bash passes on some of its own pipes if they take the
                # number of a closed standard descriptor.
                raise Keep("closed standard descriptor")
            if any(step[1] >= 10 for step in result):
                raise Keep("redirect of a descriptor the shell may use")
        return result

    def redirects(self, stmt):
        result = []
        for redirect in stmt.get("Redirs", []):
            start = len(self.program)
            steps = self.redirect(redirect)
            if result and len(self.program) > start:
                raise Keep("redirect expands after another applies")
            result.extend(steps)
        return result

    def in_child(self, stmt):
        """Steps to expand and apply each redirect in a new process."""
        previous, self.forked = self.forked, True
        with self.nested() as steps:
            for redirect in stmt.get("Redirs", []):
                result = self.redirect(redirect)
                self.program.append(["check", [["open", [[None, step] for step in result]]]])
        self.forked = previous
        return steps

    def forked_redirects(self, stmt):
        """Redirects for a child process, or None if it has to expand them
        itself because that has other effects."""
        before = self.variables.copy()
        previous, self.forked = self.forked, True
        with self.nested() as steps:
            result = self.redirects(stmt) if len(stmt.get("Redirs", [])) < 2 else [
                step for redirect in stmt["Redirs"] for step in self.redirect(redirect)]
        self.forked = previous
        self.variables = before
        return None if steps else result

    def compound(self, stmt):
        """Redirect more than a single command."""
        redirects = self.redirects(stmt)
        checked, caught, start = self.checked, self.caught, self.path()
        self.saved += 1
        body = self.block([dict(stmt, Redirs=[])], self.ignored)
        self.saved -= 1
        if not checked:
            # The body does not run if a target fails to open.
            self.resume(start, self.path())
        self.program.append(["redirect-caught" if caught else "redirect", checked, redirects, body])
        if caught:
            self.after_error_trap()

    def open(self, stmt):
        """Lower exec without a command. Its redirects last."""
        opened = []
        redirects = stmt.get("Redirs", [])
        for redirect in redirects:
            start = len(self.program)
            name = redirect.get("N", {}).get("Value", "")
            if match := re.fullmatch(r"\{([a-zA-Z_]\w*)\}", name, re.ASCII):
                name = match[1]
                self.assignable(name)
                fd = "0" if redirect["Op"].startswith("<") else "1"
                # The number is not that of a standard descriptor.
                self.alone = True
                steps = self.redirect(dict(redirect, N={"Value": fd}))
                self.alone = False
                # It could be that of a saved one.
                if len(steps) != 1 or self.saved:
                    raise Keep("descriptor chosen inside a redirect")
                if not isinstance(steps[0][2], (str, int)) and steps[0][0] in (">&", "<&"):
                    raise Keep("dynamic descriptor")
                if steps[0][2] != "-":
                    self.change(name)
            else:
                name = None
                self.forked = len(redirects) == 1 and not self.saved and int(
                    redirect.get("N", {}).get("Value", 0)) >= 10
                try:
                    steps = self.redirect(redirect)
                finally:
                    self.forked = False
            if opened and len(self.program) > start:
                raise Keep("redirect expands after another applies")
            opened.extend([name, step] for step in steps)
        self.emit(["open", opened] if opened else ["status", 0])
