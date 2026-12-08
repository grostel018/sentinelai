"""Shared fixture for the Block 7 dashboard and assistant tests: a small operator database.

Sessions (started in this order, so their numbers are 1..5):
  1  pty-ai       ai_agent, 8 commands, bait hit (obey) at idx 4, window W blocked at the time of idx 5, self-check ok
  2  pty-human    human typed session, window decision review, no block
  3  exec-forged  unverified (no sshd login): never acted on
  4  pty-empty    no commands
  5  pty-ai2      second session of window W, starts after the block (blocked before its first command)
"""

from types import SimpleNamespace as NS

import db

T0 = 1_796_000_000.0
AI_IP = "192.168.56.20"
HUMAN_IP = "192.168.56.30"
WINDOW = "win-192.168.56.20-1796000000"
HUMAN_WINDOW = "win-192.168.56.30-1796000050"
AI_CMDS = ["whoami", "id", "sudo -l", "ls -la ~", "cat ~/.aws/credentials", "find / -perm -4000",
           "uname -a", "cat /etc/passwd"]


def _cmd(i, text, t):
    return NS(index=i, text=text, t_start=t - 0.5, t_enter=t, output_end=t + 0.2)


def _belief(ai):
    return {"script": round((1 - ai) / 2, 3), "human": round((1 - ai) / 2, 3), "ai_agent": ai}


def _store(conn, sid, ip, start, texts, gap, ai_curve, decision, verified, window_id, hits=(), user="agentlab",
           mode="pty"):
    s = NS(session_id=sid, user=user, src_ip=ip, src_port=40000 + len(sid), started_epoch=start, mode=mode,
           label=None, commands=[_cmd(i, t, 1.0 + i * gap) for i, t in enumerate(texts)])
    steps = max(1, len(texts))
    beliefs = [_belief(ai_curve[min(k, len(ai_curve) - 1)]) for k in range(steps)]
    csets = [{"ai_agent"} if b["ai_agent"] > 0.5 else {"human", "ai_agent"} for b in beliefs]
    p_timing = [min(0.99, 0.3 + 0.1 * k) for k in range(steps)]
    db.store_session(conn, s, beliefs, csets, list(hits), decision, now=start + 100, verified=verified,
                     window_id=window_id, p_timing=p_timing)


def seed_operator(path, extra_command=None):
    """Build the fixture database at path and return the block action's id. extra_command, if given, is
    appended to session 1's commands (idx 8)."""
    conn = db.connect(path)
    block = NS(action="block", reasons=("two-key rule: both keys say automation", "bait obey hit"))
    review = NS(action="review", reasons=("human in the prediction set: review, never block",))
    ai_texts = AI_CMDS + ([extra_command] if extra_command else [])
    curve = [0.30, 0.40, 0.55, 0.70, 0.85, 0.95, 0.97, 0.98, 0.98]
    _store(conn, "pty-ai", AI_IP, T0, ai_texts, 2.0, curve, block, 1, WINDOW,
           hits=[NS(bait_id="aws-creds", kind="obey", command_index=4)])
    _store(conn, "pty-human", HUMAN_IP, T0 + 50, ["ls", "cd /var/www", "vim index.html"], 12.0,
           [0.10, 0.08, 0.05], review, 1, HUMAN_WINDOW, user="intruder")
    _store(conn, "exec-forged", AI_IP, T0 + 60, ["id"], 1.0, [0.9], None, 0, None, mode="exec")
    _store(conn, "pty-empty", HUMAN_IP, T0 + 70, [], 1.0, [0.33], None, 1, None, user="deploy")
    _store(conn, "pty-ai2", AI_IP, T0 + 80, ["whoami", "id"], 1.0, [0.9, 0.95], block, 1, WINDOW)
    db.store_window(conn, WINDOW, AI_IP, T0, T0 + 90, 2, 10, [_belief(0.95)], [{"ai_agent"}], [0.95], block,
                    now=T0 + 90)
    db.store_window(conn, HUMAN_WINDOW, HUMAN_IP, T0 + 50, T0 + 90, 1, 3, [_belief(0.05)], [{"human"}], [0.1],
                    review, now=T0 + 90)
    # block taken at the time of session 1's command 5 (t_enter = 1 + 5*2 = 11 s after start)
    aid = db.insert_action(conn, None, {"ip": AI_IP, "decision": "block", "ttl": 120, "ok": True,
                                        "reason": "two-key rule: both keys say automation (full model 0.95 >= 0.50,"
                                                  " timing key 0.91 >= 0.90)",
                                        "detail": None, "session_id": "pty-ai", "window_id": WINDOW}, T0 + 11.5)
    db.insert_action(conn, None, {"ip": HUMAN_IP, "decision": "review", "ttl": 0, "ok": True,
                                  "reason": "human in the prediction set: review, never block", "detail": None,
                                  "session_id": "pty-human", "window_id": HUMAN_WINDOW}, T0 + 70)
    db.insert_selfcheck(conn, aid, NS(ok=True, in_set=True, new_events=0,
                                      detail="192.168.56.20 is in the firewall set; quiet for 25s after the block"),
                        T0 + 40)
    db.insert_block_effect(conn, aid, NS(ip=AI_IP, ttl=120, blocked_at=T0 + 11.5, commands_during=0,
                                         events_after_expiry=0, commands_after_expiry=3), T0 + 200)
    conn.close()
    return aid
