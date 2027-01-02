Each .vt file is the output of a 64 by 16 pseudoterminal with TERM=linux.
The .txt file beside it is pyte's screen before quitting, with trailing
whitespace removed. Vim deletes and edits a line, less pages and scrolls,
and htop searches with only the PID and state of init shown.

Run record.py here with the workspace's nixpkgs vim, less, htop and
python3 with pyte on PATH and TERMINFO pointing to ncurses' share/terminfo.
The fixture versions are Vim 9.2.1252, less 710, htop 3.5.3 and pyte 0.8.2.
The programs can issue different updates for the same final screen.
