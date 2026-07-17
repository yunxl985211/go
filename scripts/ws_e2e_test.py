"""端到端 WebSocket 实时推送验证脚本。"""
import json
import threading
import time
import urllib.request
import websocket

BASE = "http://127.0.0.1:17890"
WS_URL = "ws://127.0.0.1:17890/ws"

received = []
lock = threading.Lock()
connected = threading.Event()


def on_open(ws):
    print("[WS] 已连接")
    connected.set()


def on_message(ws, message):
    msg = json.loads(message)
    data = msg.get("data")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception:
            pass
    with lock:
        received.append((msg["event"], data))
    etype = msg["event"]
    if etype == "log":
        print(f"[WS<-log]    [{data.get('level')}] {data.get('message')}")
    elif etype == "progress":
        print(f"[WS<-prog]    done={data.get('done')}/{data.get('total')} pct={data.get('percent')}")
    elif etype == "result":
        print(f"[WS<-result]  {data.get('type')} {data.get('name')} @ {data.get('target')}")
    elif etype == "task_state":
        print(f"[WS<-state]   {data.get('task_id')[:8]} -> {data.get('state')}")


def on_error(ws, error):
    print(f"[WS] 错误: {error}")


def on_close(ws, *_):
    print("[WS] 已关闭")


ws = websocket.WebSocketApp(WS_URL, on_open=on_open, on_message=on_message,
                            on_error=on_error, on_close=on_close)
t = threading.Thread(target=ws.run_forever, daemon=True)
t.start()
connected.wait(timeout=5)

# 创建一个扫描任务
body = json.dumps({
    "name": "WS联调测试",
    "kind": "discovery",
    "targets": ["127.0.0.1"],
    "options": {"top_ports": 10, "concurrency": 20, "timeout_sec": 1, "service_fingerprint": True}
}).encode()
req = urllib.request.Request(f"{BASE}/api/scan", data=body,
                             headers={"Content-Type": "application/json"})
resp = json.loads(urllib.request.urlopen(req).read())
print(f"[HTTP] 已创建任务: {resp['task_id']}")

# 等待事件流入
time.sleep(3)
ws.close()
time.sleep(0.3)

with lock:
    counts = {}
    for ev, _ in received:
        counts[ev] = counts.get(ev, 0) + 1
print("\n=== 收到事件统计 ===")
for ev, n in sorted(counts.items()):
    print(f"  {ev}: {n}")
assert counts.get("task_state", 0) >= 2, "应至少收到 pending+running+completed 状态"
assert counts.get("log", 0) >= 1, "应收到日志"
print("\n[OK] WebSocket 实时推送验证通过")
