import hashlib
import sys
import tarfile

def digest(stream):
    value = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        value.update(chunk)
    return value.hexdigest()

archive, pinned, executable, member_name = sys.argv[1:]
with open(archive, 'rb') as source:
    if digest(source) != pinned.lower():
        raise SystemExit('Binaryen archive changed or does not match its release pin')
    source.seek(0)
    with tarfile.open(fileobj=source, mode='r:gz') as package:
        matches = [member for member in package.getmembers() if member.name == member_name]
        if len(matches) != 1 or not matches[0].isfile():
            raise SystemExit('Binaryen archive has no unique regular executable member')
        with package.extractfile(matches[0]) as contents:
            expected = digest(contents)
with open(executable, 'rb') as installed:
    if digest(installed) != expected:
        raise SystemExit('Installed Binaryen executable does not match the pinned archive')
print('Verified existing Binaryen v117 executable: ' + expected)
