"""Explicit OpenAI Responses listener, local functions only, through ServiceClient.

Wire reference: https://developers.openai.com/api/docs/guides/function-calling
No provider state, SDK, automatic tool execution or provider/model fallback.
"""

import time
import threading

from .io_work import Budget, budget
from .providers import ModelResponse
from .remote_contract import SHORT, TEXT, obj, seq, validate
from .service_client import Operation, ServiceError, json_bytes, json_value


class ResponsesProvider:
    name = "openai"

    def __init__(self, client, *, models, operation="model.responses"):
        self.client, self.models, self.operation = client, frozenset(models), operation
        if not self.models or client.operations.get(operation) != Operation("POST", "/openai/v1/responses"):
            raise ValueError("explicit Responses grant required")

    def complete_bounded(self, request, *, budget_s, cancelled=None):
        """The synchronous assistant's finite adapter seam, without giving its
        pure tool loop any socket/thread/transport imports.
        """
        with budget(Budget(time.monotonic() + budget_s, cancelled or threading.Event())):
            result = self.complete(request)
            from .io_work import limits
            limits()
            return result

    def complete(self, request):
        if request.model not in self.models or type(request.max_output_tokens) is not int or not 1 <= request.max_output_tokens <= 32768:
            raise ServiceError("protocol")
        tools, names = [], set()
        for tool in request.tools:
            validate(tool, obj({"name": SHORT, "description": TEXT, "input": ("map", SHORT, TEXT, 64)}))
            if tool["name"] in names:
                raise ServiceError("protocol")
            names.add(tool["name"])
            tools.append({"type": "function", "name": tool["name"], "description": tool["description"],
                "strict": False, "parameters": {"type": "object", "properties": {
                    k: {"type": "string", "description": v} for k, v in tool["input"].items()},
                    "additionalProperties": False}})
        messages = []
        for m in request.messages:
            if (not isinstance(m, dict) or set(m) - {"role", "content", "kind"}
                    or m.get("role") not in {"user", "expert", "assistant", "tool", "platform"} or "content" not in m):
                raise ServiceError("protocol")
            # EITL's persisted tool transcript is application data, not an invented
            # provider tool-call id. Its JSON keeps call/result structure intact.
            content = m["content"] if isinstance(m["content"], str) else json_bytes(m["content"]).decode()
            messages.append({"role": "assistant" if m["role"] == "assistant" else "user", "content": content})
        if request.prompt:
            messages.append({"role": "user", "content": request.prompt})
        if not messages:
            raise ServiceError("protocol")
        body = {"model": request.model, "instructions": request.system, "input": messages, "tools": tools,
                "max_output_tokens": request.max_output_tokens, "store": False, "stream": False}
        started = time.monotonic()
        status, answer = self.client.call(self.operation, body)
        if (status != 200 or not isinstance(answer, dict) or answer.get("object") != "response"
                or answer.get("status") != "completed" or not isinstance(answer.get("model"), str)
                or not answer["model"] or len(answer["model"]) > 256 or not isinstance(answer.get("output"), list)):
            raise ServiceError("protocol")
        text, calls, ids = [], [], set()
        if len(answer["output"]) > 128:
            raise ServiceError("protocol")
        for item in answer["output"]:
            if not isinstance(item, dict):
                raise ServiceError("protocol")
            kind = item.get("type")
            if kind == "message":
                validate(item, obj({"id": SHORT, "type": ("enum", ("message",)), "role": ("enum", ("assistant",)),
                    "status": ("enum", ("completed",)), "content": seq(obj({"type": ("enum", ("output_text",)),
                        "text": TEXT, "annotations": seq(("enum", ()), 0)}, {"logprobs": seq(("enum", ()), 0)}), 128)}))
                text.extend(p["text"] for p in item["content"])
            elif kind == "function_call":
                validate(item, obj({"type": ("enum", ("function_call",)), "name": SHORT, "call_id": SHORT,
                    "arguments": TEXT}, {"id": SHORT, "status": ("enum", ("completed",))}))
                if item["name"] not in names or item["call_id"] in ids:
                    raise ServiceError("protocol")
                ids.add(item["call_id"])
                args = json_value(item["arguments"].encode())
                if not isinstance(args, dict):
                    raise ServiceError("protocol")
                calls.append({"id": item["call_id"], "name": item["name"], "input": args})
            elif kind == "reasoning":
                validate(item, obj({"id": SHORT, "type": ("enum", ("reasoning",)), "summary": seq(obj({
                    "type": ("enum", ("summary_text",)), "text": TEXT}))}))
            else:
                raise ServiceError("protocol")  # provider-run/unsupported tool output never accepted
        usage = answer.get("usage")
        if usage is not None and not isinstance(usage, dict):
            raise ServiceError("protocol")
        def count(k):
            value = usage.get(k) if usage is not None else None
            if value is not None and (type(value) is not int or not 0 <= value < 2**31):
                raise ServiceError("protocol")
            return value
        return ModelResponse("".join(text), answer["model"], self.name, "https", self.client.origin + "/openai/v1/responses",
                             count("input_tokens"), count("output_tokens"),
                             int((time.monotonic() - started) * 1000), tuple(calls))
