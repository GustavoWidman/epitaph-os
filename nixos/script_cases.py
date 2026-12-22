"""Generate service scripts by composing words and finite control flow."""

import json
import random
import shlex

from snippets import parse_bash


# The tables are also used to construct complete expressions, so tokens
# occur in valid operator positions as well as arbitrary argument lists.
DEFAULTS = ("-", ":-", "+", ":+", "=", ":=", "?", ":?")
TRIMS = ("#", "##", "%", "%%")
REPLACE = ("/", "//")
CASES = ("^", "^^", ",", ",,")
SLICES = (":", "::")
UNARY = "-a -b -c -d -e -f -g -h -k -L -n -p -r -s -S -u -w -x -z".split()
BINARY = "= == != < > -nt -ot -ef -eq -ne -lt -le -gt -ge".split()
DOUBLE = "-e -f -d -h -L -s -r -w -x -z -n -b -c -p -S -g -u -k -O -G".split()
COMPARE = "= == != -eq -ne -lt -le -gt -ge".split()
ORDER = "< > -nt -ot -ef".split()
REGEXES = ["^a", "a$", "^[a-z]+$", "[^a-c]*x?$", "a.c", "^a*b?", ".", "^[A-Za-z0-9_-]+$", "^[^b]+$", "b[c/]?a", "^.?$"]
PREFIX = "++ -- + - ! ~".split()
INFIX = "+ - * / % ** << >> < > <= >= == != & ^ | && || ,".split()
ASSIGN = "= += -= *= /= %= <<= >>= &= ^= |=".split()
NUMBERS = ["0", "1", "-2", "010", "08", "0x", "0x10", "2#101", "64#_",
           "9223372036854775807", "9223372036854775808", "18446744073709551617"]
PATTERNS = ["", "a", "b", "#", "%", "#a", "%c", "*", "?", "[a-z]", "[!b]", "&",
            r"\&", r"\\&", r"\/", '"#"', "'%'", '"*"', "'?'", "'&'", '"&"', "'/'",
            "$p", '"$p"', "$(echo a)", "'a b'"]
OFFSETS = ["0", "1", " -1", " -2", "n", "$n", "n + 1", "(n)", " -n", "99", "08", "m", "n/0", "$(echo 1)", "$p", "${#x}"]
VALUES = ["", "a", "abcabc", "+(a|b)", "a&b", "#a", "%c", "&", "*", "?", "[a]", "a/b", "a b", "éa",
          "a:b", "ABC", "Éa", "1", "010", "0x10", "08", "\\", r"\&", r"\\&", r"\*", "a\\b"]
ESCAPES = [r"\a", r"\b", r"\e", r"\E", r"\f", r"\n", r"\r", r"\t", r"\v", r"\\",
           r"\c", r"\0", r"\101", r"\077", r"\x41", r"\u0042", r"\U00000043", r"\u00e9", r"\q",
           r"\"", r"\'", r"\?", "\\", r"\8", r"\x", r"\xg", r"\u", r"\1", r"\0101", r"\x414"]
IFS = ["", " ", " \t\n", ":", " :", ",:", "a", "\t", "\n", "\\", "a:b"]


SETTINGS = ["set -e", "set +e", "set -u", "set +u", "set -x", "set +x", "set -f", "set +f", "set -E", "set +o errtrace",
            "set -ex", "set -eu", "set -euo pipefail", "set -e -o pipefail", "set +ex", "set -o xtrace",
            "set +o nounset", "set -o errexit -o nounset", "set +o pipefail", "set -xe -o noglob",
            "set +o noglob", "shopt -s nullglob", "shopt -u nullglob dotglob",
            "shopt -s inherit_errexit", "shopt -u inherit_errexit", "shopt -s dotglob"]
QUERIES = ["shopt -q nullglob", "shopt -pq inherit_errexit", "shopt -q dotglob nullglob"]
OPENS = ["{A}>out", "{A}<a", "{B}>&1", "{A}>>out", "{B}<>out", "3>out", "9>>out", "3<&0", "4>&1", "5<>out",
         "3>|out", ">out", ">>out", "2>&1", "200>out", "10>out", "<a", "&>out", "&>>out", "3>missing/a",
         "{A}>missing/a", "3>a 4>missing/a", "3>out {B}>&3", "{A}<a 5<&$A", "{A}>@", "3>@", "3<@", "3>&$A",
         "3>&@", ">&@", "3>&1 >out", "<missing", "4>out 4>&3", "3<<<@", "{A}<<<@", ">& out"]
CLOSES = ["3>&-", "3<&-", "{A}>&-", "{B}<&-", "9>&-", "{x}>&-", ">&-", "<&-", "4>&- 3>&-", "3>&$x"]
USES = ["echo one >&3", 'echo two >&"$A"', "tool x >&$A", "tool copy <&3", 'read -r i <&3; echo "$?$i"',
        "tool fds", 'echo "$A $B"', "tool fds 3>&-", "tool fds 5>&1", "tool fds 200>&1 12>&200",
        "{ tool fds; echo in; } 4>out", "{ echo x >&4; tool fds >&4; } 4>&1", "f 3>out", "( tool fds; echo sub >&3 ) 3>&1",
        'x=$(echo cap >&3; tool fds); echo "$x"', "echo p | tool copy >&$B", "tool copy <&$A",
        'while read -r i <&"$A"; do echo "$i"; break; done', "echo z >&$x", "tool z >&$x", "tool copy <>out",
        'tool z >${unset:=out}; echo "$unset"', "echo z >a >$x", "tool z >a >$x", 'tool z >$((n += 1)); echo "$n"',
        "( : ) >${unset:=out}; echo $unset", "echo z >&3 >&-", "tool z 5>&4 4>&3 3>&5", "<$x; echo $?", ">$x; echo $?",
        "tool copy <out", 'z=$(<out); echo "$z"', "echo q >out 2>&1 >&2", "echo q | { tool copy >&3; tool fds; }"]
FILLS = ["a=(@ b)", "a=()", "a=(@)", "a+=(@)", "a+=(@ '' \"$x\")", "readarray -t a <<<@", "mapfile a <<<@",
         "readarray -t a < <(echo @; printf 'b c')", "readarray -d '' -t a < <(printf 'x\\0y z\\n\\0')",
         "readarray -d '' a < <(echo @)", "read -ra a <<<@", "read -r -a a <a", "IFS=: read -ra a <<<@",
         'a+=("${a[@]}")', 'a=("${a[@]}" @)', "declare -a a", "declare -a a=(@)", "declare b", "declare b=@",
         "while read -r i; do a+=(\"$i\"); done < <(echo @; echo two)", "readarray -t a </dev/null"]
READS = ['echo "${#a[@]}" "${#a[*]}"', 'tool "${a[@]}"', 'for i in "${a[@]}"; do echo "$i"; done', 'echo "${a[*]}"',
         'echo "$a" "${a[0]}" "${a[1]}" "${a[7]}"', 'if (( ${#a[@]} > 1 )); then echo many; fi', 'x=${a[1]}; echo "$x"',
         '[[ ${#a[@]} -gt 0 && ${a[0]} == a* ]] && echo some', 'printf "<%s>" "${a[@]}"', 'IFS=,; echo "${a[*]}"',
         'echo "$b" "$?"', 'x=$(tool "${a[@]}"); echo "$x"', 'echo "${#a}" "${a:-none}"', 'echo "$((a + 1))"']
PIPES = ["tool copy < <(@)", "cat_ <(@)", "tool --x=<(@) <(@)", "while read -r i; do echo \"$i\"; tool fds; done < <(@)",
         "{ tool copy; tool fds; } < <(@)", "h <(@)", "read -r i < <(@); echo \"$i$?\"", "exec 3< <(@); tool copy <&3",
         "x=$(tool copy < <(@)); echo \"$x$?\"", "if tool copy < <(@); then echo yes; fi", "tool copy < <(tool copy < <(@))",
         "( tool copy < <(@); )", "tool copy < <(@) | tool copy", "! tool copy < <(@)", "tool z < <(@) >out"]
BODIES = ["echo @", "false; echo after", "exit 3", "tool ignored", "tool fds", "echo \"$x$?\"", "x=in; echo \"$x\"", "f; echo x",
          "tool raw", "echo one; echo two", "( false; echo sub )", "set +e; false; echo on", 'echo "$unset"; echo unset']
TRAPS = ['echo "T$?$x"', "cleanup", 'cleanup; echo "$?"', "tool $x", 'x=t; false; echo "$x$?"', "exit", "exit 9", "false",
         '(false; exit); echo "$?"', "if [ $? = 3 ]; then echo three; fi", "echo err >&2", 'y=$(echo "$x"); echo "$y"',
         'echo "$nope"; echo no', 'echo "$x"; tool fail; echo "$i"', 'exit "$x"', "tool fds; false", "x=z tool env",
         'for i in "$i" b; do echo "$i"; done', "tool copy <a >out", "echo T | tool copy", 'readarray -t b <<<"$x"', "exec tool ok"]
ENDS = ["exit 3", "exit", 'exit "$n"', "exit $x", 'exit "$x"', "exit $n $n", "exit -- 4", "false", 'echo "$nope"', ": ${nope?gone}",
        ": ${nope?gone} >out", "(exit 4)", "exec 7<missing/file", "[[ a = b ]]", "[[ a = b ]] >out", "tool fail", "tool fail >out",
        "y=$(false)", 'echo "$((1 / (n - 2)))"', "exec tool ok", "! true", "true | false", "test a = b >out", "leave 5", 'leave "$x"',
        "leave a b", "cd missing 2>/dev/null", "x=later", "nested", "x=a tool fail"]
PLACES = ["@", "f() { local x=in i=in; @; }; f", "{ @; } >out", "f() { local x=in; { @; } >out; }; f; tool copy <out",
          "for x in p q; do @; done >out", "if @; then echo yes; fi", "@ || echo no", "f() { @; }; f || echo no", "f() { @; }; f >out",
          "(@)", "y=$(@); echo \"$y\"", "echo a | (@)", "case a in a) @ ;; esac", "f() { g() { local i=g; @; }; g; }; f",
          "while true; do @; break; done", "true && @", "if [ -f a ]; then @; fi; x=end"]
ERRORS = ['failed="$failed $?$x"', "s=1 l=$?", 'echo "E$?$x" >&2', "caught", 'false; echo "$?"', "exit", "exit 9", 'exit "$?"',
          "tool $x", 'x=e; echo "$?$x"', "(exit 6)", 'y=$(false); echo "$?$y"', 'if [ $? = 3 ]; then n=9; fi', '((n += 1))',
          'for i in "$i" b; do x="$x$i"; done', "echo E | tool copy", ":", 'echo "$nope"', "x=z tool env", "tool fail >out", "exec tool ok",
          'case $? in 1) s=one ;; *) s=other ;; esac', "tool fds", 'x="$x$?"; [ "$x" = 1 ]']
FAILING = ["false", "(exit 3)", "tool fail", "tool fail >out", "x=z tool fail", "x=z tool fail >${unset:=out}", "tool ok >missing/a",
           "[ a = b ]", "[[ a = b ]]", "((0))", "y=$(false)", "y=$(exit 4) z=1", "true | (exit 5)", "(exit 5) | true", "! true", "! false",
           "{ false; }", "{ :; } >missing/a", "{ false; echo in; } >out", "false && true", "true && false", "false || false", "false || true",
           "f() { false; return 4; }; f", "f() { false; x=in; }; f", "f() { return 6; }; f >out", "f() { :; }; f >missing/a",
           "f() { return 6; }; f", "f() { [ a = b ] && echo in; }; f",
           ">missing/a", "<missing/a", "exec 5<missing/a", "exec tool ok >missing/a", "read -r i </dev/null", "cd missing", "test a = b >out",
           "(false; echo in)", "(exit 2) >out", "(:) >missing/a", "if false; then :; fi", "if true; then false; fi", "while false; do :; done",
           "for j in 1 2; do false; done", "for j in 1 2; do [ $j = 2 ]; done", "case a in a) false ;; esac", "until true; do :; done",
           'local z=1', 'export z=$(false)', 'echo "$((1 / 0))"', ": ${nope?gone}", "set -e; false; echo on", "( set -e; false; echo on )",
           "y=$(set -e; false; echo on); echo $y", "printf %d x", "echo a >&9", "shopt -q nullglob", "tool copy < <(false)",
           "a=($(false))", "a+=(b $(exit 3))", "read -ra a </dev/null", "true; false; true", "false; false", "exit 3", "exit"]
STATES = ["PATH=$PATH:/other", "PATH=$i/bin", "umask 027", "x=changed", "caught() { echo redefined; }", 's=0', "l=0", 'x="$s$l"',
          "for j in a b; do x=$x$j; done", 'for j in 1 2; do PATH=$PATH:$j; done; echo "$PATH$j"', "warn() { echo own; }", "warn a 'b c'",
          'if (( l > 0 )); then echo "l$l"; fi', "(( s += l ))", "[[ $l -gt 0 ]]", 'l="n=7"; (( l > 0 ))', "read -r l <<<n=5; ((l)); echo $n",
          'echo "$systemConfig/a"', 'if [ -e "$systemConfig" ]; then echo is; fi', 'x=${systemConfig##*/}', "cd dir", "unset l", "trap - ERR",
          "trap '' ERR", "trap 'x=other' ERR", "if [ -f a ]; then trap 'x=some' ERR; fi", "( trap 'echo sub$?' ERR; false; echo in )"]
DEFINITIONS = ["f() { echo 1; }; f; f() { echo 2; }; f", "if [ -f a ]; then f() { echo 3; }; f; fi", "{ f() { echo 4; }; f b; }",
               "for i in 1 2; do f() { echo \"$i$1\"; }; f \"$x\"; done", "(f() { echo sub; }; f); f() { echo out; }; f",
               "f() { g() { echo \"g$1\"; }; g \"$1\"; }; f a; f b", "x=$(f() { return 3; }; f; echo \"$?\"); echo \"$x\""]
NAMES = ['T=tool; $T "$x"', 'export T="tool a"; $T $x', "f() { local T=tool; $T b; }; f", 'for _ in 1 2; do echo "$x"; done',
         "while read -r _ i; do echo \"$i\"; done <<<@", "read -r i _ <<<@; echo \"$i\"", 'HOME=$x; tool "$HOME"; echo "$HOME"',
         'export HOME="$x"; echo "${HOME:-none}"; (HOME=q; echo "$HOME"); echo "$HOME"', 'PATH=$PATH; tool "$x"',
         'f() { local HOME=/a; echo "$HOME"; }; f; echo "${#HOME}"']
HELPERS = ["drop() { unset x; }", "drop() { x=put; }", "drop() { local x=own; }", "drop() { local x; unset x; }", "drop() { :; }",
           "drop() { export x; }", "drop() { y=2; }", "drop() { read -r x <<<read; }", "drop() { (unset x); }", "drop() { drop2; }; drop2() { unset x; }",
           "drop() { x=$(echo sub); }", "drop() { for x in a b; do :; done; }", "drop() { ((n += 1)); }", "drop() { : \"${x:=unset}\"; }"]
CALLERS = ['f() { local x=2; drop; echo "$x"; }', "f() { drop; echo \"$x\"; }", "f() { local x; drop; echo \"${x-gone}\"; }",
           'f() { for i in 1 2; do echo "$x$y$n"; drop; done; }', 'f() { local x=2; g; echo "$x"; }; g() { local x=3; drop; echo "$x"; }',
           'f() { local x=2; g; echo "$x"; }; g() { drop; echo "$x"; }', 'f() { local x=2; (drop; echo "$x"); echo "$x"; }',
           'f() { while [ "$n" -lt 9 ]; do n="${n}0"; drop; echo "$x$y"; done; }', 'f() { local x=2; unset x; echo "${x-gone}"; drop; echo "${x-gone}"; }',
           'f() { local y=$x; for i in a b; do for j in a b; do drop; echo "$x$y$n"; done; done; }']
# How a number arrives from a file or a command.
COUNTS = ["5", "5\\r", "\\r5", " 5", "5 ", "\\t5\\v", "5\\f", "\\n5", "+5", "-5", "--5", "+ 5", "5 5", "5x", "0x5", "05", "008", "", " ", "5\\302\\240",
          "9223372036854775807", "9223372036854775808", "-9223372036854775808", "\\377", "5\\0", "5\\n6",
          "n=7", "n+=1", "x=3"]
COUNTED = ['[ "$c" -eq 5 ] && echo yes || echo "$?"', 'test 5 -lt "$c" && echo yes || echo "$?"', '[[ $c -eq 5 ]] && echo yes || echo "$?"',
           '[ $c -ge -5 ] && echo yes || echo "$?"', '(exit "$c"); echo "$?"', 'g() { return "$c"; }; g; echo "$?"', 'printf "%d" "$c"; echo "$?"',
           'echo "$((c + 1))"', 'echo "$(( $c - 1 ))"', '(( c > 1 )) && echo yes || echo "$?"', 'echo "$((3-$c))"', 'echo "$((3+$c))" "$((-$c))"',
           'echo "${HOME:0:c}"', 'echo "$n${HOME:c:1}$n"', 'echo "${HOME:$c:1}"', 'n=$c; ((n--)); echo "$n"', 'read -r u v <<<"$c"; echo "$u$v"',
           'for i in $c; do echo "$i"; done', 'case $c in [0-9]) echo digit ;; [0-9]*) echo digits ;; *) echo other ;; esac', 'echo "${#c}${c%?}"']
# What a kernel does not take as an argument.
SIZES = ['tool "$l"', 'x=$l tool ok', 'tool "$l" >out', '(tool "$l")', 'y=$(tool "$l")', 'tool "$l" | tool copy', 'exec tool "$l"', '{ exec tool "$l"; }',
         'tool "$l" 2>missing/a']
# Bash needs very long for a pattern with a star that matches late or never.
LARGE = ['echo "${#l}"', 'y=${l//z/yy}; echo "${#y}"', 'y=${l%% *}; echo "${#y}"', 'y=${l##*z}; echo "${#y}"', 'y=${l#* }; echo "${#y}"', 'y=${l% *}; echo "${#y}"',
         'case $l in *x*) echo hit ;; *) echo miss ;; esac', '[[ $l == *zz ]] && echo hit', 'echo "${l:0:3}${l: -3}"', 'tool copy <<<"$l" >out',
         'echo "$l" >out', 'printf "%s:%d" "$l" 7 >out', 'printf %q "$l" >out', 'for i in $l; do echo "${#i}"; done', 'y=${l/"$l"/same}; echo "$y"',
         'y=${l^^}; echo "${y:0:2}"', 'read -r y <<<"$l"; echo "${#y}"', '[[ $l < y ]] && echo less || echo more', 'export l; echo "${l:1:2}"; tool ok',
         '[[ $l =~ ^z ]] && echo hit', 'y=$l$l; echo "${#y}"', 'set -- "$l" b; echo "$#"', 'a=("$l" b); echo "${#a[@]}"', 'l=$(echo "$l"); echo "${#l}"']
CONTEXTS = [
    "@ #", "(@ #)\n#", "{ @ #; } || echo caught\n#", "x=$(@ #); echo \"$x$?\"\n#",
    "if @ false; then :; fi; #", "if [ -f a ]; then @ else @ fi; #",
    "for i in 1 2; do @ # ; @ done; #", "while true; do @ break; done; #",
    "case a in a) @ ;; *) @ ;; esac; #", "g() { @ return 0; }; g; #",
    "g() { [ -f z ] && { @ return 1; }; @ }; g; #", "echo a | { @ tool copy; }; #",
    "{ @ } >out; #", "g() { @ #; }; g || echo caught; #", "@ true && @ #",
    "[ -f z ] && { @ exit 1; }; #", "until [ -f a ]; do @ exit; done; #",
]


class Grammar:
    def __init__(self, seed):
        self.rng = random.Random(seed)

    def word(self, depth=2):
        pick = self.rng.choice
        if depth and self.rng.randrange(5) == 0:
            return self.parameter(depth - 1)
        if depth and self.rng.randrange(3) == 0:
            child = self.word(depth - 1)
            kind = self.rng.randrange(4)
            if kind == 0:
                return "${x" + pick(DEFAULTS) + child + "}"
            if kind == 1:
                return "$(" + self.statement(depth - 1) + "\n)"
            if kind == 2:
                return "pre" + child + '"post"'
            return child + self.word(depth - 1)
        return pick(["a", "2", "''", "'p q'", '"$x"', "$x", '"$?"', "$?", "$#", "$1", '"$@"',
                     "$(<a)", "$(echo 2)", "$((n + 1))", "{a,b}", "a*", "[aZ]", "dir/*",
                     "$*", '"$*"', "$9", '"$2"', "${x:-word}", "${x%a}", "${#x}", '"$i"', "0x10",
                     "~", "~/a", "a~b", '"$HOME"', "${x:0:1}", '"${x^}"'])

    def statement(self, depth):
        pick = self.rng.choice
        if depth and self.rng.randrange(2):
            left = self.statement(depth - 1)
            right = self.statement(depth - 1)
            # Drain the pipe before the consumer body. Otherwise an early
            # reader exit races the writer and makes SIGPIPE unpredictable.
            # Newlines also terminate here-documents in compound lists.
            return pick([f"if {left}\nthen {right}\nelse echo $?\nfi",
                         f"for i in {self.word(depth - 1)}; do {left}\n{right}\ndone",
                         f"while read -r i; do {left}\n{right}\ndone <<<line",
                         f"until true; do {left}\ndone",
                         f"{{ {left}\n}} && {{ {right}\n}}",
                         f"{{ {left}\n}} || {{ {right}\n}}",
                         f"( {left}\n{right}\n)", f"! {{ {left}\n{right}\n}}",
                         f"{{ {left}\n}} | {{ while read -r line; do :; done; {right}\n}}",
                         f"y=$( {left}\n{right}\n); echo \"$y\""])
        a, b = self.word(depth), self.word(depth)
        op = pick(["=", "!=", "-eq", "-lt"])
        # A generated substitution containing a slash may yield an
        # absolute pathname. Keep redirects inside the fixture.
        target = "out" + a if "/" in a and a != "dir/*" else a
        return pick([
            f"printf '<%s>\\n' {a} {b}", f"echo {a} {b}", f"tool {a}",
            f"[ {a} {op} {b} ]", f"test {a} {op} {b}", f"[[ {a} {op} {b} ]]",
            f"[ -n {a} ]", f"test -f {a}", f"case {a} in {b}) echo hit;; *) echo miss;; esac",
            f"for i in {a}; do echo \"$i\"; done", f"x={a}; echo \"$x\"",
            f"local x={a}; echo \"$x\"", f"export x={a}; echo \"$x\"",
            f"x={a} tool env", f"echo data >{target}", f"read -r i <<<{a}; echo \"$i\"",
            f"read -r i <<END\n{a}\nEND\necho \"$i\"", "f one 'two words'",
            f"echo {a} | while read -r i; do :; done", f"printf '%q' {a}", f"exec tool {a}",
            "return 3", "return", "break", "continue", "exit 4", "exit", "false", "true", ":",
            f"f {a} {b}", f"f() {{ local x={a}; echo \"$x\"; }}; f",
            f"case {a} in {b}|abc) echo hit;; *) echo miss;; esac",
            "((n += 1))", "echo $?", "tool fail", "echo err >&2",
            pick(SETTINGS), pick(SETTINGS) + "; " + pick(["false", "x=$(false; echo a)", "tool a*"]),
            pick(QUERIES) + " && echo on",
        ])

    def parameter(self, depth=1, operator=None):
        pick = self.rng.choice
        op = operator or pick(DEFAULTS + TRIMS + REPLACE + CASES + SLICES + ("length",))
        if op == "length":
            return "${#x}"
        if op in CASES:
            return "${x" + op + "}"
        if op in SLICES:
            return "${x" + ":".join(["", pick(OFFSETS), pick(OFFSETS)][:len(op) + 1]) + "}"
        word = pick(PATTERNS)
        if depth and self.rng.randrange(4) == 0:
            word = self.word(depth - 1)
        if op in REPLACE:
            word += "/" + pick(PATTERNS)
        return "${x" + op + word + "}"

    def expansion(self):
        pick = self.rng.choice
        value = self.parameter()
        if self.rng.randrange(2):
            value = '"' + value + '"'
        context = pick([
            "tool @", "x=@; echo \"$x\"", "echo ok >out@", "read -r i <<END\n@\nEND\necho \"$i\"",
            "case a in @) echo hit;; *) echo miss;; esac", "for i in @; do echo \"$i\"; done",
            'f() { tool "$1"; }; f @', 'echo "${p/a/@}"', 'echo "${p#@}"',
            'echo $(( @ + 1 ))', "test -n @", "[ @ = a ]", "[[ @ == a ]]",
            '[[ a == @ ]]', 'export y=@; echo "$y"', 'f() { local y=@; echo "$y"; }; f',
            'read -r y <<<@; echo "$y"', 'x=@ tool env', 'echo "@post"', 'tool pre@post',
            'z=(@); tool "${z[@]}"', '[[ @ != "$x" ]]', 'case @ in a) :;; *) echo no;; esac', 'printf "<%s>\\n" @',
        ])
        return context.replace("@", value, 1)

    def tests(self):
        pick = self.rng.choice
        count = self.rng.randrange(9)
        left, right = self.word(1), self.word(1)
        if self.rng.randrange(4) == 0:
            return f"[[ {self.condition(self.rng.randrange(3))} ]]" + pick(["", " || echo $?"]) + "; echo \"$? $x\""
        # These unary tests need state the interpreter does not model.
        # Exercise the build-time rejection after split words, too.
        if count == 8 and self.rng.randrange(4) == 0:
            op = pick(["-o", "-t", "-v", "-R", "-O", "-G", "-N"])
            operand = "pipefail" if op == "-o" else pick(["a", "1", "x"])
            expr = f"$z -a {op} {operand}"
            return "z=$(echo 1); " + pick([f"[ {expr} ]", f"test {expr}"])
        tokens = UNARY + BINARY + ["(", ")", "!", "-a", "-o", "-q", "", "a", "1", "dir", "missing"]
        args = [pick(tokens) for _ in range(count)]
        if count in (2, 3) and self.rng.randrange(2):
            args = [pick(UNARY), pick(tokens)] if count == 2 else [pick(tokens), pick(BINARY), pick(tokens)]
        if self.rng.randrange(4) == 0:
            args = ["(", *args[:4], ")", pick(["-a", "-o"]), pick(tokens)]
        setup = ""
        if args and self.rng.randrange(2):
            start = self.rng.randrange(len(args))
            end = self.rng.randint(start + 1, len(args))
            setup = "z=$(printf %s " + shlex.quote(" ".join(args[start:end])) + ")\n"
            words = [*map(shlex.quote, args[:start]), "$z", *map(shlex.quote, args[end:])]
        else:
            words = list(map(shlex.quote, args))
        if self.rng.randrange(4) == 0:
            words = pick([[pick(UNARY), left], [left, shlex.quote(pick(BINARY)), right]])
        command = pick(["test @", "[ @ ]"]).replace("@", " ".join(words))
        return setup + command + ' && echo yes || echo "$?"'

    def condition(self, depth):
        pick = self.rng.choice
        if depth and self.rng.randrange(4):
            left, right = self.condition(depth - 1), self.condition(depth - 1)
            return pick([f"{left} && {right}", f"{left} || {right}", f"( {left} )", f"! {left}",
                         f"! ( {left} || {right} )", f"( {left} || {right} ) && ! {left}"])
        left, right = self.word(1), self.word(1)
        return pick(["", "! "]) + pick([
            left, f"{pick(DOUBLE)} {left}", f"{pick(DOUBLE)} {pick(['a', 'dir', '/dev/null', 'alias'])}",
            f"{left} {pick(COMPARE)} {right}", f"{left} {pick(ORDER)} {right}", f"a -nt {pick(['Z', 'none'])}",
            f"{left} =~ {pick(REGEXES)}"])

    def arithmetic(self):
        pick = self.rng.choice
        left = pick(["n", "m", "$n", *NUMBERS])
        right = pick(["n", "m", "0", "1", "2", "3", "-1", "010"])
        op = pick(PREFIX + INFIX + ASSIGN + ["?:", "post++", "post--"])
        if op in ASSIGN:
            expr = f"n {op} {right}"
        elif op in ("++", "--"):
            expr = op + "n"
        elif op.startswith("post"):
            expr = "n" + op[4:]
        elif op == "?:":
            expr = f"{left} ? {right} : 0"
        elif op in PREFIX and (op not in INFIX or self.rng.randrange(2)):
            expr = f"{op} ({left})"
        else:
            expr = f"({left}) {op} {right}"
        initial = pick([*NUMBERS, "m", ""])
        return f"m=2; n={initial}\n" + pick([
            f'echo "$(({expr}))" "$n"', f"(( {expr} )) || echo $?; echo \"$n\"",
            f'z=$(({expr})); echo "$z" "$n"', f'[[ "{expr}" -eq 1 ]] || echo $?; echo "$n"',
        ])

    def printing(self):
        pick = self.rng.choice
        args = " ".join(self.word(1) for _ in range(self.rng.randrange(5)))
        escape = pick(ESCAPES)
        fmt = "".join(pick(["%d", "%s", "%q", "%%", escape, ":"]) for _ in range(self.rng.randint(1, 4)))
        return pick([f"printf {pick(['-- ', ''])}{shlex.quote(fmt)} {args}",
                     f"echo {pick(['-e', '-E', '-n', '-ne', '-enE'])} {shlex.quote(escape)} {args}"])

    def reading(self):
        pick = self.rng.choice
        names = ["u", "v", "w", "z"][:self.rng.randrange(5)]
        opts = pick(["", "-r ", "-d '' ", "-r -d '' ", "-d '' -r "]) + pick(["", "-- "])
        sep = pick(["", "IFS=" + shlex.quote(pick(IFS)) + " "])
        data = pick([r"a b\n", r" a:b::c: \n", r"a\ b:c\n", r"a\:b:c\n", r"a\\b\n",
                     r"a\0b\0", r"a\nb\0", r"a\\\nb\n", r"a\t b", r"\0", "", "tail"])
        show = " ".join('"$' + name + '"' for name in names or ["REPLY"])
        return (f"printf '{data}' | {{ {sep}read {opts}{' '.join(names)} && echo ok || echo $?; "
                f"tool {show}; }}")

    def shell(self):
        pick = self.rng.choice
        option = pick(["set -e", "set -o errexit", "set -o pipefail", "set +o pipefail",
                       "set -f", "set -o noglob", "shopt -s dotglob", "shopt -s nullglob",
                       "shopt -s dotglob nullglob"])
        word = self.word(1)
        return pick([
            f"tool a*; {option}; tool * missing*; false | true || echo caught",
            f"tool $x; IFS={shlex.quote(pick(IFS))}; tool $x; unset IFS; tool $x",
            "cd alias; tool pwd; umask 027; echo data >file; tool copy <file",
            "f() { local z; declare -x x=local; tool env; return -1; }; f || echo $?; tool env",
            f"declare -a z=(a {word}); " + 'tool "${z[@]}" "${#z[@]}" "${#z[*]}"',
            f"z=({word} b); " + 'for i in "${z[@]}"; do echo "$i"; done',
            "f() { echo \"$#\" \"$*\"; tool \"$@\"; }; f one 'two words'",
            'test "$$" -gt 0; test -n "$0"; echo ok',
            'echo "$(dirname /a/b///)" "$(basename /a/b///)"',
            'f() { tool "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"; }; f a b c d e f g h i',
            'for i in */*; do tool "$i"; done; tool */*',
            'f() { local x=42; export x; test "$x" = 42 && return 2; }; f || echo "$?"',
            'n=1; while (( n < 3 )); do echo "$n"; (( n++ )); done',
            'for i in a b; do while read -r j; do echo "$i$j"; break; done <<<line; done',
            'if [ -f a ]; then echo yes; else echo no; fi >out; tool copy <out',
            'declare -x x=a; x=b y=c tool env; tool env',
            'echo first >out; echo second >>out; tool copy 0<out 2>&1',
            'echo hi |& { while read -r i; do echo "$i"; done; } | tool copy',
            'for i in a b; do echo "$i"; done >out; while read -r i; do echo "$i"; done <out',
            'unset x; export x; x=exported; tool env; unset x; tool env',
            'for i in a b; do for j in 1 2; do echo "$i$j"; ' + pick(["break", "continue"]) + ' 2; done; done',
            "n=0; until (( n >= 2 )); do ((++n)); echo \"$n\"; done",
            'if false; then :; elif [ "$?" = 1 ]; then echo yes; else echo no; fi',
            'echo err >&2; { echo one; echo two; } &>out; echo end 1>>out; tool copy <out',
            'echo err 2>&1 |& tool copy; >out; echo ok >>out',
            'while read -r i; do echo "$i"; done <<-END\n\t$x\n\tEND',
            'read i <<\'END\'\n$x\nEND\necho "$i"',
            'f() { echo "$1"; }; f ok >out; tool copy <out',
            'for i in {a,{b,c}} {a,} {01..4..2} {d..a}; do echo "$i"; done',
            'function f { local x=local; echo "$x"; return; }; f',
            'printf "ok\\n" >a; z=$(<a); echo "$z"; exec tool ok',
        ])

    def script(self):
        return self.activation() if self.rng.randrange(3) == 0 else self.service()

    def service(self):
        pick = self.rng.choice
        if self.rng.randrange(4):
            group = pick([self.expansion, self.expansion, self.tests, self.arithmetic,
                          self.printing, self.reading, self.shell, self.options,
                          self.descriptors, self.arrays, self.processes, self.traps, self.names, self.errors,
                          self.helpers, self.counts, self.sizes, self.signs])
            header = pick(["", "", "#strict\n", "#strict\n", "set -x\n"])
            value = shlex.quote(pick(VALUES))
            setup = pick([f"x={value}", f"export x={value}", f"x=$(printf %s {value})", "unset x"])
            return header + setup + "\np=$(printf %s " + shlex.quote(pick(VALUES)) + ")\nn=2\ni=one\n" + group() + pick(["", "\necho \"$?$x\""])
        return self.compound()

    def arrays(self):
        pick = self.rng.choice
        fills = [pick(FILLS).replace("@", self.word(1)) + pick([";", "\n", ' || echo "$?";']) for _ in range(self.rng.randint(1, 3))]
        reads = "; ".join(pick(READS) for _ in range(self.rng.randint(1, 3)))
        return self.placed(" ".join(fills), reads)

    def processes(self):
        pick = self.rng.choice
        command = pick(PIPES)
        while "@" in command:
            command = command.replace("@", pick(BODIES).replace("@", self.word(1)), 1)
        return "h() { tool copy <\"$1\"; tool fds; }\n" + self.placed(
            pick(["", pick(SETTINGS) + ";"]), command.replace("cat_ ", "tool cat ") + pick(["", "; echo \"$?\"; tool fds"]))

    def traps(self):
        """End a shell in every way, with a trap to run or without."""
        pick = self.rng.choice
        body = pick(TRAPS)
        change = pick([f"trap {shlex.quote(body)} EXIT;"] * 4 + [f"trap {shlex.quote(body)} EXIT; trap - EXIT;", ""])
        end = pick(PLACES).replace("@", pick(ENDS))
        define = 'cleanup() { local r=$?; echo "c$r$x"; return "$r"; }\nleave() { return "$@"; }\nnested() { local x=n; exit "$n"; }\n'
        change = pick(["", "set +e; ", "set -u; ", "set -eu; ", "unset nope; "]) + change
        shape = pick(["@ #", "@ #", "@ #", "(@ #)", "y=$(@ #); echo \"$?$y\"", "echo a | (@ #)", "@ (#); echo \"$?\"",
                      "h() { @ }; h; #", "if [ -f a ]; then @ fi; #", "for j in 1 2; do @ done; #", "y=$( (@ #) ); echo \"$?$y\""])
        end += pick(["", "\necho \"next$?\""])
        # A traced trap stays on Bash.
        define = pick(["set +x\n"] * 5 + [""]) + define
        return define + shape.replace("@", change).replace("#", end)

    def failures(self):
        """Commands which fail in every position, some of them in a place
        that hides it, and what the script does in between."""
        pick = self.rng.choice

        def command():
            kind = self.rng.randrange(8)
            text = pick(STATES) if kind < 2 else self.statement(1) if kind == 2 else pick(FAILING)
            if kind > 4:
                # The generated body may define a function in a function.
                text = pick(PLACES).replace("@", text)
            return text + pick(["", "", '\necho "$?$x$s$l"'])

        return "\n".join(command() for _ in range(self.rng.randint(1, 4)))

    def errors(self):
        """Run commands with an ERR trap."""
        pick = self.rng.choice
        start = pick(["", "set +e\n", "set +e\n", "set +e\n", "set -u\n", "set +e -o pipefail\n", "set -E\n"])
        setup = 's=0 l=0 failed=\ncaught() { local r=$?; echo "c$r$x" >&2; false; return 7; }\n'
        trap = f"trap {shlex.quote(pick(ERRORS))} ERR\n"
        shape = pick(["@#", "@#", "@#", "(@#)", "y=$(@#); echo \"$y\"", "h() { @# }; h", "if [ -f a ]; then @fi; #", "#@#", "echo a | { @# }"])
        body = shape.replace("@", trap)
        while "#" in body:
            body = body.replace("#", self.failures() + "\n", 1)
        return start + setup + body + '\necho "$?$x$s$l$failed"'

    def activation(self):
        """Bodies for the wrapper which NixOS puts around its snippets."""
        bodies = []
        for _ in range(self.rng.randint(1, 3)):
            bodies.append(self.failures() if self.rng.randrange(5) else self.service())
        return "#activation\n" + "\n#snippet\n".join(bodies)

    def helpers(self):
        """Functions which share or hide variables, defined once or twice."""
        pick = self.rng.choice
        calls = [pick(HELPERS), pick(CALLERS), "f"]
        for _ in range(self.rng.randrange(3)):
            calls += pick([[pick(HELPERS)], [pick(CALLERS)], ['echo "$x$y$n"']]) + ["f"]
        return "y=0; j=\n" + "\n".join(calls) + '\necho "${x-gone}$y$n"'

    def counts(self):
        pick = self.rng.choice
        text = "".join(pick(COUNTED) + "\n" for _ in range(self.rng.randint(1, 3)))
        return f"c=$(printf '{pick(COUNTS)}')\n" + text + 'echo "$n$x"'

    def sizes(self):
        """Values which a process cannot get as an argument, and commands
        which do not run for that reason."""
        pick = self.rng.choice
        value = pick(["l=$(tool long)", "l=x$(tool long)x", "l=é$(tool long)é", 'l="$(tool long) $x"'])
        command = pick(SIZES) if self.rng.randrange(2) else pick(LARGE)
        shape = pick(["@", "@", "@ || echo \"caught $?\"", "if @; then echo yes; else echo \"no $?\"; fi", "! @", "f() { @; echo in; }; f || echo out",
                      "set +e; @", "@ && echo yes", "set +e; trap 'echo \"E$?\"' ERR; @", "trap 'echo \"T$?\"' EXIT; @"])
        return value + "\n" + shape.replace("@", "{ " + command + "; }" if ";" in command else command) + '\necho "next $?"'

    def signs(self):
        """Arithmetic without the blanks that keep signs apart."""
        pick = self.rng.choice

        def operand():
            return pick(["n", "$n", "k", "$k", "5", "-5", "(k)", "($k)", "-$k", "+$n", "--n", "++n", "n--", "n++", "~k", "!n", "- $k", "${k}", "0"])

        text = operand()
        for _ in range(self.rng.randint(1, 3)):
            text += pick(["+", "-", "*", "-", "+", "<", "==", "&&", "?1:", ",", " - ", "- ", " -", "**", "%"]) + operand()
        return f"k={pick(['-2', '-1', '$(echo -3)', '4', '+2'])}; n=$(echo {pick(['3', '-3', '0'])})\n" + pick([
            f'echo "$(({text}))"', f"(({text})) || echo $?", f'[[ {text.replace(" ", "")} -eq 1 ]] && echo yes' if not set(text) & set("<()&!?") else f'y=$(({text})); echo "$y"',
            f'echo "${{HOME:{text.split(",")[0]}:1}}"' if "?" not in text and "++" not in text and "--" not in text else f'echo "$(({text}))"',
        ]) + '\necho "$n$k"'

    def names(self):
        pick = self.rng.choice
        return self.placed(pick(DEFINITIONS + NAMES).replace("@", self.word(1)) + ";", pick(NAMES + DEFINITIONS).replace("@", self.word(1)))

    def options(self):
        """Change options in one of the places that shares or isolates
        them, then run commands whose behavior depends on them."""
        pick = self.rng.choice
        change = " ".join(pick(SETTINGS) + ";" for _ in range(self.rng.randint(1, 2)))
        effect = pick(["false; echo here", 'echo "$unset"; echo here', "false | true; echo here",
                       "tool z* a*", self.statement(1), "x=$(false; echo a); echo \"$x\"",
                       "f; echo here", "{ f; } || echo no", "(false; echo a); echo here"])
        return self.placed(change, effect)

    def placed(self, change, effect):
        effect = "{ " + effect + "\n}"
        return "f() { false; echo in; }\n" + self.rng.choice(CONTEXTS).replace("@", change).replace("#", effect)

    def descriptors(self):
        """Open and close descriptors which outlive the command, and look
        at them from the shell and from its children."""
        pick = self.rng.choice

        def target():
            word = self.word(1)
            return "out" + word if "/" in word and word != "dir/*" else word

        def use():
            return "; ".join(pick(USES) for _ in range(self.rng.randint(1, 2)))

        change = ""
        for _ in range(self.rng.randint(1, 3)):
            change += "exec " + pick(OPENS + CLOSES).replace("@", target()) + "; "
            if self.rng.randrange(3) == 0:
                change += use() + "; "
        effect = use()
        if self.rng.randrange(2):
            effect += "\nexec " + pick(CLOSES + OPENS).replace("@", target()) + "\n" + use()
        return self.placed(change, effect)

    def compound(self):
        pick = self.rng.choice
        header = pick(["", "", "#strict\n", "#strict\n", "set -x\n"])
        value = pick(["''", "1", "010", "08", "0x10", "'a b'", "'a*'", "a", "'a:b'", "$(echo 1)"])
        setup = pick([f"x={value}", f"export x={value}", "unset x", f"x={value}"])
        statements = [setup, "n=2", "i=one"]
        if self.rng.randrange(3) == 0:
            statements.append("f() { " + self.statement(1).replace("f one 'two words'", "echo \"$@\"") + "\n}")
            statements.append(pick(["f a b", "for i in a b; do f \"$i\"; done", "if f a; then echo yes; fi"]))
        statements.extend(self.statement(self.rng.randrange(3)) for _ in range(self.rng.randint(1, 3)))
        return header + "\n".join(statements)


def shrink(body, fails):
    """Delete whole statements, including nested ones, while the mismatch remains."""
    def spans(node):
        if isinstance(node, list):
            for child in node:
                yield from spans(child)
        elif isinstance(node, dict):
            # Removing an increment or a break can turn a finite loop
            # into an infinite one. Only remove such loops as a whole.
            if node.get("Type") == "WhileClause":
                return
            for stmt in node.get("Stmts", []):
                yield stmt["Pos"]["Offset"], stmt["End"]["Offset"]
            for child in node.values():
                yield from spans(child)

    while True:
        parsed = parse_bash(body + "\n")
        if parsed.returncode:
            return body
        # shfmt reports byte offsets, including in UTF-8 locales.
        source = body.encode()
        for start, end in spans(json.loads(parsed.stdout)):
            candidate = (source[:start] + source[end:]).decode()
            if candidate != body and fails(candidate):
                body = candidate
                break
        else:
            return body
