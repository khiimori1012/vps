"""通过 Server 酱 Turbo 推送，回执只保留状态和编号。"""

import http.client
import json
import re
from urllib.parse import urlencode


HOST = "sctapi.ftqq.com"


def read_sendkey(path):
    key = path.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"SCT[A-Za-z0-9_-]{8,160}", key):
        raise ValueError("Server 酱密钥格式不正确")
    return key


def submit(path, title, body):
    key = read_sendkey(path)
    payload = urlencode({"title": title, "desp": body, "noip": "1"}).encode()
    connection = http.client.HTTPSConnection(HOST, timeout=10)
    try:
        try:
            connection.connect()
        except OSError:
            return {"status": "failed", "reason": "connection"}
        connection.request("POST", f"/{key}.send", payload,
                           {"Content-Type": "application/x-www-form-urlencoded"})
        with connection.getresponse() as response:
            result = json.loads(response.read(65536))
            code = result.get("code") if isinstance(result, dict) else None
            if type(code) is int and code != 0:
                return {"status": "failed", "code": code}
            if type(code) is int and code == 0 and 200 <= response.status < 300:
                receipt = {"status": "accepted", "code": code}
                data = result.get("data")
                push_id = data.get("pushid") if isinstance(data, dict) else None
                if re.fullmatch(r"[0-9]{1,24}", str(push_id)):
                    receipt["push_id"] = str(push_id)
                return receipt
    except (OSError, ValueError, http.client.HTTPException):
        # 请求可能已经被接收，不能凭连接报错判断是否需要重发。
        pass
    finally:
        connection.close()
    return {"status": "unknown"}
