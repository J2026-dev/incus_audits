"""Bounded, local-only diagnostics for Chat Completions (no provider text)."""
import http.client
import json
import secrets
import socket
import ssl
import threading
import time


class HTTPStatus(OSError):
    def __init__(self, status):
        super().__init__('provider_http_error')
        self.status = status


class InvalidReply(Exception):
    pass


HINTS = {
    'timeout': '等待模型服务超时。请核对中转记录和上游响应耗时。',
    'dns': '主控无法解析模型服务域名。请检查服务地址与 DNS。',
    'tls': '模型服务 TLS 连接失败。请检查证书、域名及主控系统时间。',
    'disconnected': '模型服务或代理提前断开连接。请核对上游超时和服务状态。',
    'network': '主控与模型服务通信失败。请检查出站网络与服务状态。',
    'stream_format': '未收到兼容的流式回复。请确认中转支持 SSE，或改用非流式接收。',
    'invalid_json': '模型服务未返回有效 JSON。请核对接口地址以及代理是否返回了网页或流式响应。',
    'too_large': '模型回复超过接收上限。请缩短输出。',
    'invalid_format': '未收到兼容的 Chat Completions 回复。请核对模型及接口格式。',
    'provider_error': '模型服务返回错误对象。请在服务商后台核对调用记录。',
    'empty': '模型未返回可用正文。请检查模型是否只返回了推理内容或工具调用。',
    'refused': '模型拒绝回答或回复被过滤。请人工核查证据。',
    'truncated': '模型回复达到长度限制，未取得完整结论。请检查模型的上下文和输出限制。',
    'unknown': '模型分析未完成，原因未能分类。请核对服务商调用记录。',
}
HTTP_HINTS = {
    400: '请求被模型服务拒绝。请核对模型名称、接口兼容性与上下文长度。',
    401: '模型服务鉴权失败。请检查 API Key 是否有效。',
    402: '模型服务要求付费。请检查账户余额或订阅状态。',
    403: '模型服务拒绝访问。请检查模型授权与访问限制。',
    404: '未找到模型或接口。请核对 Base URL 与模型名称。',
    408: '上游请求超时。请检查服务商或代理的超时限制。',
    413: '请求过大。请检查代理或模型服务的请求大小限制。',
    422: '模型服务无法处理请求。请核对模型与接口参数。',
    429: '模型服务限流或配额不足。请检查并发、调用频率及可用额度。',
    504: '上游网关等待模型超时。请检查代理或模型服务端的超时限制。',
    524: '上游代理等待源站超时。请核对上游响应耗时。',
}


def text(reply):
    """Never turn reasoning, tool calls or incomplete output into an audit verdict."""
    if type(reply) is not dict:
        raise InvalidReply('invalid_format')
    if reply.get('error') is not None:
        raise InvalidReply('provider_error')
    choices = reply.get('choices')
    if type(choices) is not list or not choices or type(choices[0]) is not dict:
        raise InvalidReply('invalid_format')
    choice = choices[0]
    message = choice.get('message')
    if choice.get('finish_reason') == 'content_filter' or type(message) is dict and message.get('refusal'):
        raise InvalidReply('refused')
    if choice.get('finish_reason') == 'length':
        raise InvalidReply('truncated')
    if type(message) is not dict or choice.get('finish_reason') not in (None, 'stop') or message.get('tool_calls') or message.get('function_call'):
        raise InvalidReply('invalid_format')
    value = message.get('content')
    if type(value) is list:
        if not all(type(part) is dict and part.get('type') == 'text' and type(part.get('text')) is str for part in value):
            raise InvalidReply('invalid_format')
        value = ''.join(part['text'] for part in value)
    if value is not None and type(value) is not str:
        raise InvalidReply('invalid_format')
    if not value or not value.strip():
        raise InvalidReply('empty')
    # PostgreSQL text cannot store NUL; a JSON decoder can also yield isolated surrogates.
    if '\x00' in value or any(0xd800 <= ord(c) <= 0xdfff for c in value):
        raise InvalidReply('invalid_format')
    return value


def _code(exc):
    if isinstance(exc, InvalidReply) and len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in HINTS:
        return exc.args[0]
    if isinstance(exc, HTTPStatus):
        return 'http' if type(exc.status) is int and 300 <= exc.status <= 599 else 'unknown'
    if isinstance(exc, TimeoutError):
        return 'timeout'
    if isinstance(exc, socket.gaierror):
        return 'dns'
    if isinstance(exc, ssl.SSLError):
        return 'tls'
    if isinstance(exc, (ConnectionResetError, http.client.IncompleteRead, http.client.RemoteDisconnected)):
        return 'disconnected'
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return 'network'
    if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
        return 'invalid_json'
    return 'unknown'


class Trace:
    """One outbound request. Retain only local IDs, progress and bounded numbers."""
    def __init__(self, stream):
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self.request_id = secrets.token_hex(16)
        self.stream = stream is True
        self._data = dict(request_id=self.request_id, stream=self.stream, stage='preparing', started_at=int(time.time()))

    def _elapsed(self):
        return max(0, int((time.monotonic() - self._started) * 1000))

    def mark(self, stage, status=None):
        with self._lock:
            self._data['stage'] = stage
            if stage == 'headers':  # request() returned, NOT an upstream acknowledgement.
                self._data['sent_ms'] = self._elapsed()
            if stage == 'body' and type(status) is int and 100 <= status <= 599:
                self._data.update(response_status=status, headers_ms=self._elapsed())

    def finish(self, result=None):
        with self._lock:
            self._data['elapsed_ms'] = self._elapsed()
            if result is not None:
                self._data['stage'] = 'complete'
                usage = result.get('usage')
                if type(usage) is dict:
                    for key in ('prompt_tokens', 'completion_tokens'):
                        value = usage.get(key)
                        if type(value) is int and 0 <= value <= 10**9:
                            self._data[key] = value
            return self._data.copy()

    def snapshot(self):
        with self._lock:
            values = self._data.copy()
            if 'elapsed_ms' not in values:
                values['elapsed_ms'] = self._elapsed()
            return values


_TIMEOUT_HINTS = {
    'connect': '连接模型服务超时。主控尚未发送审计正文，请核对网络和 TLS 连接。',
    'send': '发送模型请求时超时。无法确认中转是否收全，请先核对调用记录。',
    'headers': '主控已发出请求，但等待响应头超时。中转可能仍在处理或已计费，请先核对调用记录。',
    'body': '已收到响应头，但未能在等待时限内收完正文。请核对中转是否中断或缓冲了响应。',
}


class Failure(ValueError):
    """Only these fixed labels and numeric measurements may cross the API boundary."""
    def __init__(self, exc, timeout, trace):
        self.trace = trace.finish()
        elapsed = self.trace['elapsed_ms']
        code = _code(exc)
        status = exc.status if code == 'http' else None
        self.details = dict(code=code, http_status=status, timeout_seconds=timeout, elapsed_ms=elapsed)
        super().__init__(failure_hint(self.details, self.trace))


def failure_hint(details, trace):
    # A durable receipt stores only measurements and codes, never provider text.
    code, status = details['code'], details['http_status']
    elapsed, timeout = details['elapsed_ms'], details['timeout_seconds']
    if status:
        fallback = ('模型接口返回重定向，未继续转发。请填写最终地址。' if status < 400 else
                    '模型服务暂时异常，请核对上游状态。' if status >= 500 else '模型请求被拒绝，请核对服务商调用记录。')
        hint = f'HTTP {status} · ' + HTTP_HINTS.get(status, fallback)
    elif code == 'timeout':
        hint = _TIMEOUT_HINTS.get(trace.get('stage'), HINTS[code])
    else:
        hint = HINTS[code]
    return f'{hint}（本次耗时 {elapsed / 1000:.1f} 秒，网络超时设置 {timeout} 秒）'
