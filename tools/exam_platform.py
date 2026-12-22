"""Minimal client for the competition exam platform.

This module implements only the endpoints documented in
`答题平台Agent操作面.md` / `endpoints.json`.

Safety:
- never OCR or bypass the login captcha;
- never store passwords/tokens on disk;
- write APIs require explicit `--yes` / GUI confirmation;
- no automatic submit unless the caller explicitly asks.

The platform's documented rule is: external AI tools are forbidden in the
formal contest. Use this adapter only for organizer-authorized test accounts.
"""

from __future__ import annotations

import base64
import json
import random
import re
import string
from dataclasses import dataclass
from typing import Any

import requests
from Crypto.Cipher import AES

BASIC_AUTH = "d2ViX2FwcDpzcHJpbmctbWljcm9zZXJ2aWNlLWV4YW0tc2VjcmV0"
CRED_KEY = b"1234567887654321"


def encrypt_credential(password: str) -> str:
    p = password.encode("utf-8")
    p += b"\x00" * ((-len(p)) % 16)
    return base64.b64encode(AES.new(CRED_KEY, AES.MODE_CBC, CRED_KEY).encrypt(p)).decode()


def random_str(n: int = 17) -> str:
    return "".join(random.choice(string.digits) for _ in range(n))


def fmt_answer(answer: str, typ: int) -> str:
    answer = str(answer or "").strip()
    if typ == 0:
        return answer.strip().upper()[:1]
    if typ == 3:
        letters = [x for x in answer.upper() if "A" <= x <= "Z"]
        return ",".join(dict.fromkeys(letters))
    if typ == 5:
        try:
            obj = json.loads(answer)
            if isinstance(obj, list):
                return json.dumps([str(x) for x in obj], ensure_ascii=False)
        except Exception:
            pass
        return json.dumps([answer], ensure_ascii=False)
    return answer


@dataclass
class PlatformQuestion:
    qid: str
    subject_id: str
    typ: int
    type_label: str
    score: float
    text: str
    options: list[dict]
    answer: str | None
    submit_count: int
    answer_id: str | None
    start_time_ms: int | None
    raw: dict

    @property
    def answer_format(self) -> str:
        if self.typ == 0:
            return "单选字母（如 C）"
        if self.typ == 3:
            return "多选字母逗号串（如 A,C）"
        if self.typ == 5:
            return "填空；提交时转 JSON 数组"
        return "平台题型"


class ExamClient:
    def __init__(self, base: str, token: str | None = None, timeout: int = 20):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.s = requests.Session()

    def _headers(self, json_body: bool = False) -> dict:
        h = {"Accept": "application/json, text/plain, */*"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if json_body:
            h["Content-Type"] = "application/json;charset=UTF-8"
        return h

    def _req(self, method: str, path: str, *, params=None, json_body=None, form=None,
             raw=False):
        url = self.base + path
        h = self._headers(json_body=json_body is not None)
        try:
            r = self.s.request(method, url, params=params, json=json_body, data=form,
                               headers=h, timeout=self.timeout)
        except requests.RequestException as exc:
            raise RuntimeError(f"平台请求失败（{method} {url}）：{exc}") from exc
        if raw:
            return r
        if r.status_code == 401 and not r.text.strip():
            raise RuntimeError("平台返回 HTTP 401：token 无效或已过期，需要重新人工登录")
        try:
            return r.json()
        except Exception:
            raise RuntimeError(f"平台返回 HTTP {r.status_code} 非 JSON：{r.text[:300]}")

    def code_image(self, rand: str, tenant: str = "zst") -> bytes:
        r = self._req("GET", f"/api/user/v1/code/{rand}", params={"tenantCode": tenant}, raw=True)
        r.raise_for_status()
        return r.content

    def login(self, username: str, password: str, code: str, rand: str,
              tenant: str = "zst") -> dict:
        form = {
            "username": username,
            "credential": encrypt_credential(password),
            "randomStr": rand,
            "code": code,
            "grant_type": "password",
            "scope": "read",
        }
        try:
            r = self.s.post(self.base + "/api/auth/oauth/token",
                            headers={"Authorization": f"Basic {BASIC_AUTH}",
                                     "Content-Type": "application/x-www-form-urlencoded"},
                            data=form, timeout=self.timeout)
        except requests.RequestException as exc:
            raise RuntimeError(f"平台登录请求失败：{exc}") from exc
        try:
            j = r.json()
        except Exception:
            raise RuntimeError(f"平台登录返回 HTTP {r.status_code} 非 JSON：{r.text[:300]}")
        if j.get("access_token"):
            self.token = j["access_token"]
        return j

    def user_info(self) -> dict:
        return self._req("GET", "/api/user/v1/user/info")

    def exam_list(self, user_id: str, tenant: str = "zst") -> dict:
        return self._req("GET", "/api/exam/v1/examination/examinationList", params={
            "tenantCode": tenant, "userId": user_id, "sort": "id", "order": "+asc",
            "pageNum": 1, "pageSize": 100, "status": 0, "type": 0,
        })

    def start(self, user_id: str, examination_id: str, examination_name: str,
              tenant: str = "zst") -> dict:
        return self._req("POST", "/api/exam/v1/examRecord/start", json_body={
            "id": None, "userId": user_id, "examinationId": examination_id,
            "examinationName": examination_name, "tenantCode": tenant,
        })

    def record(self, record_id: str) -> dict:
        return self._req("GET", f"/api/exam/v1/examRecord/{record_id}")

    def subject_status(self, record_id: str) -> dict:
        return self._req("GET", f"/api/exam/v1/examRecord/{record_id}/subject-status")

    def subject_answer(self, record_id: str, subject_id: str, typ: int,
                       next_subject_id: str | None = None, next_type: int | None = None) -> dict:
        nid = next_subject_id or subject_id
        ntyp = typ if next_type is None else next_type
        return self._req("GET", "/api/exam/v1/subject/subjectAnswer", params={
            "examRecordId": record_id, "subjectId": subject_id,
            "nextSubjectId": nid, "type": typ, "nextSubjectType": ntyp, "nextType": -1,
        })

    def save_answer(self, user_id: str, examination_id: str, record_id: str,
                    subject_id: str, answer: str, typ: int, start_time_ms: int,
                    answer_id: str | None = None) -> dict:
        return self._req("POST", "/api/exam/v1/answer/saveAndNext", params={"nextType": -1},
                         json_body={
                             "id": answer_id, "userId": user_id,
                             "examinationId": examination_id, "examRecordId": record_id,
                             "subjectId": subject_id, "answer": answer, "type": typ,
                             "startTime": start_time_ms,
                         })

    def stage_submit(self, user_id: str, examination_id: str, record_id: str) -> dict:
        return self._req("POST", "/api/exam/v1/answer/stageSubmit", json_body={
            "examinationId": examination_id, "examRecordId": record_id, "userId": user_id,
        })

    def submit(self, user_id: str, examination_id: str, record_id: str) -> dict:
        return self._req("POST", "/api/exam/v1/answer/submit", json_body={
            "examinationId": examination_id, "examRecordId": record_id, "userId": user_id,
        })

    def answer_list(self, record_id: str) -> dict:
        return self._req("POST", "/api/exam/v1/answer/list", json_body={"examRecordId": record_id})

    def details(self, record_id: str) -> dict:
        return self._req("GET", f"/api/exam/v1/examRecord/{record_id}/details")


def type_label(typ: int, multi: str | None = None) -> str:
    if typ == 0:
        return "单选题"
    if typ == 3:
        return "多选题" if not multi else multi
    if typ == 5:
        return "填空题"
    if typ == 1:
        return "简答题"
    if typ == 2:
        return "判断题"
    return f"type={typ}"


def fetch_questions_partial(client: ExamClient, record_id: str
                           ) -> tuple[list[PlatformQuestion], list[dict]]:
    """Fetch every readable subject; return (questions, per-subject errors).

    Locked questions may be refused by subjectAnswer.  The caller can import
    what is readable now and merge later after stageSubmit unlocks more.
    """
    status = client.subject_status(record_id)
    rows = (status.get("data") or []) if isinstance(status, dict) else []
    out: list[PlatformQuestion] = []
    errors: list[dict] = []
    for i, row in enumerate(rows, 1):
        sid, typ = str(row.get("subjectId")), int(row.get("type", 0))
        try:
            resp = client.subject_answer(record_id, sid, typ)
            if int(resp.get("code", 0)) != 200:
                raise RuntimeError(str(resp.get("msg") or f"code={resp.get('code')}"))
            d = resp.get("data")
            if not isinstance(d, dict) or not d:
                raise RuntimeError("subjectAnswer 返回空 data（可能未解锁）")
        except Exception as exc:
            errors.append({"subject_id": sid, "type": typ, "error": str(exc)})
            continue
        ans = d.get("answer") or {}
        multi = (d.get("scoreJudgement") or {}).get("multiChoice")
        out.append(PlatformQuestion(
            qid=f"Q{i}", subject_id=sid, typ=typ,
            type_label=type_label(typ, multi), score=float(d.get("score") or 0),
            text=re.sub(r"<[^>]+>", "", str(d.get("subjectName") or "")).replace("*_", "").strip(),
            options=d.get("options") or [], answer=ans.get("answer"),
            submit_count=int(ans.get("submitCount") or 0),
            answer_id=ans.get("id"), start_time_ms=ans.get("startTime"),
            raw=d,
        ))
    return out, errors


def fetch_questions(client: ExamClient, record_id: str) -> list[PlatformQuestion]:
    qs, errors = fetch_questions_partial(client, record_id)
    if not qs and errors:
        raise RuntimeError(errors[0]["error"])
    return qs


def question_markdown(q: PlatformQuestion) -> str:
    lines = [f"# {q.qid}", "", f"【题型】{q.type_label}（平台 type={q.typ}）", "",
             q.text.strip(), ""]
    if q.options:
        lines.append("选项：")
        for o in q.options:
            lines.append(f"{o.get('optionName')}. {o.get('optionContent')}")
        lines.append("")
    lines.append(f"（平台分值：{q.score:g}；平台 subjectId：{q.subject_id}）")
    return "\n".join(lines) + "\n"
