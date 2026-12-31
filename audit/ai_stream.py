"""Strict, single-choice Chat Completions SSE reader. No retry or fallback."""
import io
import json
import time

from .ai_response import InvalidReply


_MAX_BYTES = 16_000_000
_MAX_LINE = 256_000
_MAX_EVENT = 512_000
_MAX_EVENTS = 100_000
_MAX_CONTENT = 2_000_000
_MAX_SECONDS = 600


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError('timeout')


def _lines(response, deadline):
    pending = bytearray()
    remaining = _MAX_BYTES
    while True:
        # Unlike readline(), read1 lets us check time even on a trickle without LF.
        _check_time(deadline)
        block = response.read1(min(16_384, remaining + 1))
        _check_time(deadline)
        if not block:
            # Never dispatch a partial line or an event without its blank terminator.
            raise InvalidReply('disconnected')
        start = 0
        while start < len(block):
            end = block.find(b'\n', start)
            stop = len(block) if end < 0 else end + 1
            remaining -= stop - start
            if remaining < 0 or len(pending) + stop - start > _MAX_LINE:
                raise InvalidReply('too_large')
            pending.extend(block[start:stop])
            start = stop
            if end >= 0:
                yield pending
                pending = bytearray()


def _decode(raw):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        pass
    # Do not attach an exception holding the provider's bytes.
    raise InvalidReply('invalid_json')


def _events(response, deadline):
    data = io.StringIO()
    size = count = 0
    for raw in _lines(response, deadline):
        size += len(raw)
        if size > _MAX_EVENT:
            raise InvalidReply('too_large')
        line = _decode(raw).removesuffix('\n').removesuffix('\r')
        if '\r' in line:
            raise InvalidReply('invalid_format')
        if not line:
            size = 0
            if data.tell():
                count += 1
                if count > _MAX_EVENTS:
                    raise InvalidReply('too_large')
                yield data.getvalue()[:-1]
                data = io.StringIO()
            continue
        if line.startswith(':'):
            continue
        field, _, value = line.partition(':')
        value = value.removeprefix(' ')
        if field == 'data':
            data.write(value)
            data.write('\n')
        elif field == 'event':
            if value == 'error':
                raise InvalidReply('provider_error')
            if value not in ('', 'message'):
                raise InvalidReply('invalid_format')
        elif field not in ('id', 'retry'):
            raise InvalidReply('invalid_format')


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid_constant(_):
    raise ValueError


def _chunk(data):
    try:
        return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        pass
    raise InvalidReply('invalid_json')


def _check_object(obj):
    if type(obj) is not dict:
        raise InvalidReply('invalid_format')
    if obj.get('error') is not None:
        raise InvalidReply('provider_error')
    if obj.get('refusal') is not None:
        raise InvalidReply('refused')
    if obj.get('tool_calls') is not None or obj.get('function_call') is not None:
        raise InvalidReply('invalid_format')


def _usage(value):
    if type(value) is not dict:
        raise InvalidReply('invalid_format')
    return {key: value[key] for key in ('prompt_tokens', 'completion_tokens')
            if type(value.get(key)) is int and 0 <= value[key] <= 1_000_000_000}


def _encode(part):
    if type(part) is not str or '\x00' in part:
        raise InvalidReply('invalid_format')
    try:
        return part.encode('utf-8')
    except UnicodeEncodeError:
        pass
    raise InvalidReply('invalid_format')


def _choice(choices, first):
    if type(choices) is not list or len(choices) != 1:
        raise InvalidReply('invalid_format')
    choice = choices[0]
    _check_object(choice)
    index = choice.get('index', 0)
    if type(index) is not int or index != 0 or 'message' in choice:
        raise InvalidReply('invalid_format')
    reason = choice.get('finish_reason')
    if reason == 'content_filter':
        raise InvalidReply('refused')
    if reason == 'length':
        raise InvalidReply('truncated')
    if reason == 'error':
        raise InvalidReply('provider_error')
    if reason not in (None, 'stop'):
        raise InvalidReply('invalid_format')
    delta = choice.get('delta')
    _check_object(delta)
    if 'role' in delta and (not first or delta['role'] != 'assistant'):
        raise InvalidReply('invalid_format')
    return delta, reason == 'stop'


def read(response):
    """Consume an already verified SSE HTTPResponse through [DONE].

    The caller owns the connection and its socket timeout. I/O errors propagate;
    protocol errors carry only a fixed InvalidReply code.
    """
    deadline = time.monotonic() + _MAX_SECONDS
    content = bytearray()
    usage = {}
    first = True
    stopped = tail = False
    for data in _events(response, deadline):
        _check_time(deadline)
        if data == '[DONE]':
            if not stopped:
                raise InvalidReply('disconnected')
            text = content.decode('utf-8')
            if not text.strip():
                raise InvalidReply('empty')
            reply = {'choices': [{'message': {'content': text}, 'finish_reason': 'stop'}]}
            if usage:
                reply['usage'] = usage
            _check_time(deadline)
            return reply

        chunk = _chunk(data)
        _check_object(chunk)
        choices = chunk.get('choices')
        if chunk.get('usage') is not None:
            usage = _usage(chunk['usage'])
        if stopped:
            # Only one optional usage-only chunk can follow the terminal choice.
            if tail or choices != [] or chunk.get('usage') is None:
                raise InvalidReply('invalid_format')
            tail = True
            continue
        delta, stopped = _choice(choices, first)
        first = False
        # Never use reasoning, metadata or any alternative field as answer text.
        part = delta.get('content')
        if part is not None:
            encoded = _encode(part)
            if len(content) + len(encoded) > _MAX_CONTENT:
                raise InvalidReply('too_large')
            content.extend(encoded)
