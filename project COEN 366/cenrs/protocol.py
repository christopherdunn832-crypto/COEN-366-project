"""Shared message helpers. UDP = one UTF-8 datagram; TCP = newline headers."""
from incident import LOCATIONS, CATEGORIES


def register_success(rq):
    return f"REGISTERED {rq} [{', '.join(LOCATIONS)}] [{', '.join(CATEGORIES)}]"


def register_denied(rq, reason):
    return f'REGISTER-DENIED {rq} {reason}'


def subscribed(rq):
    return f'SUBSCRIBED {rq}'


def subscription_denied(rq, reason):
    return f'SUBSCRIPTION-DENIED {rq} {reason}'


def request_number(token):
    return bool(token) and len(token) <= 32 and token.isascii() and token.isdecimal()
