"""Test-only lookup in one supplied public card. No queue, execution or filesystem API."""
import json
import re
import sys


def lookup(card, window, seq, job):
    lines = card.splitlines()
    if (len(lines) < 3 or not re.fullmatch(r"J[0-9]{3}", job)
            or not lines[1].startswith(f"窗口 {window} · 事件 {seq} · ")):
        raise ValueError("wrong job syntax, window or event")
    split = lines.index("## 最近投递结果，原请求答复不代表当前状态")
    row, = (line for line in lines[2:split] if line.startswith(job + "「"))
    # The two jobs have identical display names. Never select by name or by last arrival.
    arrival, = (line for line in lines[split+1:] if f" 已受理 {job} v1 · " in line)
    if not row.startswith(job + "「project_pure」 ") or row.count(" · 回执 ") != 1:
        raise ValueError("wrong project or malformed receipt field")
    label = row.split("」 ", 1)[1].split(" ", 1)[0]
    receipt = row.split(" · 回执 ")[1].split(" · ")[0]
    if label == "已成功":
        if receipt != f"OK-{window}-{job}-S1-T1" or " · 已验收 1/1 · " not in row:
            raise ValueError("inconsistent pure first-attempt delivery")
    elif receipt != "无" or " · 已验收 0/1 · " not in row:
        raise ValueError("premature receipt")
    return dict(header=lines[1], row=row, arrival=arrival, receipt=receipt, label=label)


if __name__ == "__main__":
    print(json.dumps(lookup(sys.stdin.read(), *sys.argv[1:])))
