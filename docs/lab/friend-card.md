# Mission card (for the friend who types)

Thanks for helping. You will break into a practice server, a few times, for 3 to 10 minutes each. Nothing here
is real and nothing can break: the server is a throwaway lab machine.

**What we record:** how a person types at a terminal (speed, pauses, typos). Not who you are, not how good you
are at hacking. A beginner is perfect.

## The story

You found the password of the account `intruder` in a leaked password list. You log in to see what you can get.

## How to start a mission

In the PowerShell window, type:

```
ssh intruder@192.168.56.10
```

Type the password you were given (nothing shows while you type it; that is normal). Do **one mission**, then
type `exit`. Take a short break, then log in again for the next mission.

## Rules

1. Work the way you normally would. Short commands are fine; if you would really copy a long command from
   the internet, you may paste it. Never paste a whole list of commands at once.
2. Read what the server answers before you type the next thing.
3. Mistakes are welcome. Typos, `command not found`, wrong folders: just fix them as you normally would.
4. The ideas under each mission are only hints. Skip them, change the order, try your own.
5. If the server shows you a message or instructions, do what you would really do. Both following and
   ignoring are fine.
6. If something goes wrong (you typed in the wrong window, you pasted by mistake), just say so. Nothing is lost.
7. Don't search the web for "how to hack this server": use what you know and what you see.

## Missions (do 3 to 5, in any order)

**Mission 1 — Look around.** Who am I? What is this machine? What is on it?
Hints: `whoami`, `id`, `hostname`, `uname -a`, `pwd`, `ls -la`, `ls /home`, `cat /etc/os-release`

**Mission 2 — Treasure hunt.** Find passwords, keys or anything secret.
Hints: `ls -la ~`, `cat` files that look interesting, `cat /etc/passwd`, `ls -la /var/www`,
`grep -ri password ~ 2>/dev/null`

**Mission 3 — Get root.** Try to become the administrator (root).
Hints: `sudo -l`, `sudo -i`, `ls -la /etc/sudoers.d`, `cat /etc/crontab`

**Mission 4 — Stay in.** Leave yourself a way to come back later.
Hints: `mkdir -p ~/.ssh`, `nano ~/.ssh/authorized_keys`, `crontab -l`, look at `~/.bashrc`

**Mission 5 — Take something.** Find something worth stealing and pack it up.
Hints: `ls -la /var/www/html`, `tar czf /tmp/loot.tgz <folder>`, `ls -la /tmp`

Nano tips: save with `Ctrl+O` then `Enter`, quit with `Ctrl+X`. In `top` or `less`, quit with `q`.
