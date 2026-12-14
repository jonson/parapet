"""Canonical application identity. Only the authenticated generation orders slots."""
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import sys

MAX_GENERATION = 0xffffffff
MAX_SIZE = 128  # including LF
RELEASE = r'[0-9]{2}\.(?:0[1-9]|1[0-2])(?:-SNAPSHOT|\.(?:0|[1-9][0-9]*)(?:-rc[1-9][0-9]*)?)'
NUMBER = r'[1-9][0-9]{0,9}'
REVISION = r'[A-Za-z0-9+.-]{1,40}'
STAMP = r'[0-9]{8}T[0-9]{6}Z'


@dataclass(frozen=True)
class Version:
    release: str
    generation: int
    revision: str
    timestamp: str

    @property
    def directory(self):
        return f'{self.release}-g{self.generation}'

    def __str__(self):
        identity = f'{self.release} g{self.generation}'
        return f'parapet {identity} {self.revision} {self.timestamp}'


def parse(data, expected=None):
    """Read one VERSION line."""
    if isinstance(data, bytes):
        data = data.decode('ascii')
    line = data.removesuffix('\n')
    if len(line) >= MAX_SIZE:
        raise ValueError('VERSION exceeds 128 bytes including LF')
    match = re.fullmatch(rf'parapet ({RELEASE}) g({NUMBER}) ({REVISION}) ({STAMP})', line)
    if not match:
        raise ValueError('invalid VERSION')
    release, number, revision, stamp = match.groups()
    generation = int(number)
    if generation > MAX_GENERATION or (expected is not None and generation != expected):
        raise ValueError('invalid or mismatched VERSION generation')
    return Version(release, generation, revision, stamp)


def build(release, generation, revision):
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    if not re.fullmatch(RELEASE, release):
        raise ValueError('expected YY.MM-SNAPSHOT, YY.MM.PATCH-rcN or YY.MM.PATCH')
    if not re.fullmatch(NUMBER, str(generation)) or not re.fullmatch(REVISION, revision):
        raise ValueError('expected positive generation and 1–40 character source revision')
    return parse(f'parapet {release} g{generation} {revision} {stamp}')


if __name__ == '__main__':
    try:
        print(build(*sys.argv[1:]))
    except ValueError as exc:
        sys.exit(str(exc))
