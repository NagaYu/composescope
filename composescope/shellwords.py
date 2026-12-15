"""Command-string splitting as the two pinned engines do it.

Docker Compose 5.8.1 (compose-go v2.17.0) splits a string `command` /
`entrypoint` with mattn/go-shellwords `Parse` (ParseEnv and ParseBacktick off).
podman-compose 1.6.0 uses Python's shlex.split. Reproduced here and checked
against the engines on bench/probes2/shellwords*.yml:

  * go-shellwords stops at the first unquoted ; & | < > (the rest of the
    string is dropped; a leading digit token before > is dropped too);
  * outside single quotes a backslash escapes any character, and \\t / \\n
    become TAB / LF (shlex: escapes outside quotes, only \\" and \\\\ inside
    double quotes, no TAB / LF);
  * an unquoted ( is an error unless it follows $, an unquoted ) is an error;
    $( ... ) and `...` keep spaces (one word), shlex splits them;
  * an unterminated quote or a trailing backslash is an error in both.
"""
import shlex


class SplitError(ValueError):
    pass


def go_shellwords(line):
    args, buf = [], ""
    escaped = dq = sq = bq = dollar = False
    got = 0  # 0 none, 1 single, 2 quoted
    for r in line:
        if escaped:
            if r == "t":
                r = "\t"
            elif r == "n":
                r = "\n"
            buf += r
            escaped = False
            got = 1
            continue
        if r == "\\":
            if sq:
                buf += r
            else:
                escaped = True
            continue
        if r in " \t\r\n":
            if sq or dq or bq or dollar:
                buf += r
            elif got:
                args.append(buf)
                buf, got = "", 0
            continue
        if r == "`":
            if not sq and not dq and not dollar:
                bq = not bq
        elif r == ")":
            if not sq and not dq and not bq:
                if not dollar:
                    raise SplitError("invalid command line string")
                dollar = False
        elif r == "(":
            if not sq and not dq and not bq:
                if not dollar and buf.endswith("$"):
                    dollar = True
                    buf += "("
                    continue
                raise SplitError("invalid command line string")
        elif r == '"':
            if not sq and not dollar:
                if dq:
                    got = 2
                dq = not dq
                continue
        elif r == "'":
            if not dq and not dollar:
                if sq:
                    got = 2
                sq = not sq
                continue
        elif r in ";&|<>":
            if not (sq or dq or bq or dollar):
                if r == ">" and buf and buf[0].isdigit() and buf[0].isascii():
                    got = 0
                break
        got = 1
        buf += r
    else:
        if escaped or sq or dq or bq or dollar:
            raise SplitError("invalid command line string")
        if got:
            args.append(buf)
        return args
    if got:
        args.append(buf)
    if sq or dq or bq or dollar:
        raise SplitError("invalid command line string")
    return args


def py_shlex(line):
    try:
        return shlex.split(line)
    except ValueError as e:
        raise SplitError(str(e)) from None
