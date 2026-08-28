# VHS tape for the README demo.
#
#   go install github.com/charmbracelet/vhs@latest
#   cargo build --release -p egresscost
#   vhs docs/demo.tape
#
# It drives the replay path against the capture committed next to it, so the
# recording is reproducible on any machine -- no Linux, no privileges, no cloud
# account, and the same numbers every time.

Output docs/assets/demo.gif

Set Shell    "bash"
Set FontSize 15
Set Width    1200
Set Height   700
Set Padding  18
Set Theme    "Catppuccin Mocha"
Set TypingSpeed 55ms

Hide
Type "export PATH=$PWD/target/release:$PATH" Enter
Type "clear" Enter
Show

Type "egresscost replay docs/example-capture.jsonl"
Sleep 700ms
Enter
Sleep 3s

# The tree opens on the most expensive process.
Down@600ms 1
Sleep 800ms
Right
Sleep 1.5s
Right
Sleep 2s

# Everything a process is talking to, and what each costs.
Down@500ms 2
Sleep 1.5s

# Re-pivot: the same bytes grouped by where they went, then by path class.
Left
Sleep 500ms
Type "p"
Sleep 2.5s
Type "p"
Sleep 2.5s
Type "p"
Sleep 1s

# Back to processes, then filter.
Type "p"
Sleep 500ms
Type "p"
Sleep 1s
Type "/"
Sleep 400ms
Type "backup"
Sleep 400ms
Enter
Sleep 2.5s

# Clear the filter and show the help.
Type "/"
Sleep 300ms
Escape
Sleep 800ms
Type "?"
Sleep 3.5s
Escape
Sleep 800ms

Type "q"
Sleep 1s
