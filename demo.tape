# DETRA Demo Recording
Output detra/demo.gif
Set Shell "bash"
Set FontSize 15
Set Width 1000
Set Height 650
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set CursorBlink false

Hide
Type "cd ~/Desktop/projects/agent-security-lab && source .venv/bin/activate"
Enter
Sleep 1s
Show

Type "pip install detra-auth"
Enter
Sleep 2s

Type "python3 -c '"
Enter
Sleep 0.3s
Type 'from detra import *'
Enter
Sleep 0.3s
Type 'print("DETRA", __version__, "loaded")'
Enter
Sleep 0.3s
Type "'"
Enter
Sleep 2s

Type "python3 detra/gif_demo.py"
Enter
Sleep 20s
