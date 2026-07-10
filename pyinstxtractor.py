"""
PyInstaller Extractor v2.0 - Dynamic Magic Detection Fork

Based on the original by Extreme Coders (https://github.com/extremecoders-re/pyinstxtractor)
with dynamic magic cookie detection - works with ANY custom PyInstaller magic bytes.

Key difference: Instead of hardcoding a specific magic signature (like b'MEI...' or b'CYB...'),
this version validates the cookie STRUCTURE by reading the last 88 bytes of the file and
checking that the offset/size/version fields form a valid PyInstaller cookie.

This means it works even if someone modifies the magic bytes in their PyInstaller build.

For best results, it is recommended to run this script in the
same version of python as was used to create the executable.
This is just to prevent unmarshalling errors(if any) while
extracting the PYZ archive.

Usage : python pyinstxtractor.py <filename>

Licensed under GNU General Public License (GPL) v3.
"""

from __future__ import print_function
import os
import struct
import marshal
import zlib
import sys
from uuid import uuid4 as uniquename


class CTOCEntry:
    def __init__(self, position, cmprsdDataSize, uncmprsdDataSize, cmprsFlag, typeCmprsData, name):
        self.position = position
        self.cmprsdDataSize = cmprsdDataSize
        self.uncmprsdDataSize = uncmprsdDataSize
        self.cmprsFlag = cmprsFlag
        self.typeCmprsData = typeCmprsData
        self.name = name


class PyInstArchive:
    PYINST20_COOKIE_SIZE = 24           # For pyinstaller 2.0
    PYINST21_COOKIE_SIZE = 24 + 64      # For pyinstaller 2.1+
    # MAGIC removed - now detected dynamically by validating structure

    PYC_MAGIC_MAP = {
        (2, 7):   b'\x03\xf3\x0d\x0a',
        (3, 0):   b'\x33\x0d\x0d\x0a',
        (3, 1):   b'\x4f\x0d\x0d\x0a',
        (3, 2):   b'\x6f\x0d\x0d\x0a',
        (3, 3):   b'\x8f\x0d\x0d\x0a',
        (3, 4):   b'\xa7\x0d\x0d\x0a',
        (3, 5):   b'\xb3\x0d\x0d\x0a',
        (3, 6):   b'\xc3\x0d\x0d\x0a',
        (3, 7):   b'\xd5\x0d\x0d\x0a',
        (3, 8):   b'\xe5\x0d\x0d\x0a',
        (3, 9):   b'\xf5\x0d\x0d\x0a',
        (3, 10):  b'\x0a\x0d\x0d\x0a',
        (3, 11):  b'\x1a\x0d\x0d\x0a',
        (3, 12):  b'\x2a\x0d\x0d\x0a',
        (3, 13):  b'\x3a\x0d\x0d\x0a',
        (3, 14):  b'\x4a\x0d\x0d\x0a',
    }

    def __init__(self, path):
        self.filePath = path
        self.pycMagic = b'\0' * 4
        self.barePycList = []

    def open(self):
        try:
            self.fPtr = open(self.filePath, 'rb')
            self.fileSize = os.stat(self.filePath).st_size
        except:
            print('[!] Error: Could not open {0}'.format(self.filePath))
            return False
        return True

    def close(self):
        try:
            self.fPtr.close()
        except:
            pass

    def _detectPycMagic(self):
        """Detect the pyc magic by searching for a Python DLL name in the binary."""
        import re

        print('[+] Scanning binary for Python version references...')
        self.fPtr.seek(0, os.SEEK_SET)
        try:
            data = self.fPtr.read()
        except MemoryError:
            self.fPtr.seek(0, os.SEEK_SET)
            data = self.fPtr.read(min(self.fileSize, 64 * 1024 * 1024))

        print('[+] Scanned {0} bytes'.format(len(data)))

        all_python_refs = re.findall(rb'python[\d._\-]{0,10}', data, re.IGNORECASE)
        if all_python_refs:
            seen = set()
            unique_refs = []
            for ref in all_python_refs:
                ref_lower = ref.lower()
                if ref_lower not in seen:
                    seen.add(ref_lower)
                    unique_refs.append(ref.decode('ascii', errors='replace'))
            print('[+] Found {0} unique Python references: {1}'.format(len(unique_refs), unique_refs[:20]))
        else:
            print('[!] No python references found in binary')

        patterns = [
            (rb'[pP][yY][tT][hH][oO][nN](\d{2,3})\.(dll|so|exe)', 'pythonXYZ.ext'),
            (rb'[pP][yY][tT][hH][oO][nN](\d)\.(\d{1,2})\.(dll|so|exe)', 'pythonX.Y.ext'),
            (rb'[pP][yY][tT][hH][oO][nN](\d)\.(\d)\.(\d{1,2})\.(dll|so|exe)', 'pythonX.Y.Z.ext'),
            (rb'[pP][yY][tT][hH][oO][nN](\d{2,3})-', 'pythonXYZ-dist'),
        ]

        for pattern, desc in patterns:
            match = re.search(pattern, data)
            if match:
                print('[+] Pattern "{0}" matched: {1}'.format(desc, match.group(0).decode('ascii', errors='replace')))
                groups = match.groups()

                if len(groups) == 2:
                    if len(groups[0]) <= 2 and groups[0].isdigit():
                        ver_str = groups[0].decode()
                        major = int(ver_str[0])
                        minor = int(ver_str[1:])
                    elif len(groups[0]) == 1:
                        major = int(groups[0])
                        minor = int(groups[1])
                        ver_str = '{0}{1}'.format(major, minor)
                    else:
                        ver_str = groups[0].decode()
                        major = int(ver_str[0])
                        minor = int(ver_str[1:])

                elif len(groups) == 3 and groups[2] is not None:
                    major = int(groups[0])
                    minor = int(groups[2])
                    ver_str = '{0}{1}'.format(major, minor)
                else:
                    ver_str = groups[0].decode()
                    if len(ver_str) == 1:
                        major = int(ver_str)
                        minor = 0
                    elif len(ver_str) == 2:
                        major = int(ver_str[0])
                        minor = int(ver_str[1])
                    else:
                        major = int(ver_str[0])
                        minor = int(ver_str[1:])

                version_key = (major, minor)
                print('[+] Extracted version: {0}.{1}'.format(major, minor))

                if version_key in self.PYC_MAGIC_MAP:
                    self.pycMagic = self.PYC_MAGIC_MAP[version_key]
                    print('[+] pyc magic set to: {0} (hex: {1})'.format(
                        repr(self.pycMagic),
                        ' '.join('{:02x}'.format(b) for b in self.pycMagic)))
                    return True
                else:
                    print('[!] Python {0}.{1} magic not in known map, trying nearest match...'.format(major, minor))
                    best_match = None
                    for ver in sorted(self.PYC_MAGIC_MAP.keys()):
                        if ver[0] == major:
                            best_match = ver
                            if ver[1] >= minor:
                                break
                    if best_match:
                        self.pycMagic = self.PYC_MAGIC_MAP[best_match]
                        print('[+] Using closest match: Python {0}.{1} -> magic {2}'.format(
                            best_match[0], best_match[1], repr(self.pycMagic)))
                        return True
                    break

        print('[!] DLL pattern detection failed, scanning for raw magic bytes...')
        magic_offsets = []
        for pos in range(0, min(len(data), self.fileSize) - 4, 4):
            chunk = data[pos:pos+4]
            if chunk[2:4] == b'\r\n' and chunk[0:2] != b'\x00\x00':
                magic_offsets.append((pos, chunk))

        if magic_offsets:
            print('[+] Found {0} potential magic byte sequences'.format(len(magic_offsets)))
            for offset, magic in magic_offsets[:5]:
                print('    offset 0x{0:x}: {1} (hex: {2})'.format(
                    offset, repr(magic), ' '.join('{:02x}'.format(b) for b in magic)))

        print('[!] FAILED: Could not detect Python version from binary')
        print('[!] pycMagic remains: {0}'.format(repr(self.pycMagic)))
        return False

    def _validate_cookie(self, data, pos, cookie_size):
        """Validate a candidate cookie by structure, not magic value."""
        if len(data) < cookie_size:
            return False
        try:
            if cookie_size >= 88:
                magic, v19, v20, tocLen, pyver, name = \
                    struct.unpack('!8sIIii64s', data[:88])
                if not (200 <= pyver <= 400):
                    return False
                name = name.rstrip(b'\0')
                if len(name) < 6 or b'python' not in name.lower():
                    return False
                if tocLen <= 0 or tocLen > self.fileSize // 2:
                    return False
                tailBytes = self.fileSize - pos - 88
                overlaySize = v19 + tailBytes
                overlayPos = self.fileSize - overlaySize
                tocPos = overlayPos + v20
                if overlayPos < 0 or tocPos < overlayPos or tocPos + tocLen > self.fileSize:
                    return False
                return True
            elif cookie_size == 24:
                magic, v19, v20, tocLen, pyver = \
                    struct.unpack('!8siiii', data[:24])
                if not (200 <= pyver <= 400):
                    return False
                if tocLen <= 0 or tocLen > self.fileSize // 2:
                    return False
                tailBytes = self.fileSize - pos - 24
                overlaySize = v19 + tailBytes
                overlayPos = self.fileSize - overlaySize
                tocPos = overlayPos + v20
                if overlayPos < 0 or tocPos < overlayPos or tocPos + tocLen > self.fileSize:
                    return False
                return True
        except:
            pass
        return False

    def checkFile(self):
        print('[+] Processing {0}'.format(self.filePath))
        print('[+] File size: {0} bytes ({1:.2f} MB)'.format(self.fileSize, self.fileSize / (1024*1024)))

        self.cookiePos = -1
        self.pyinstVer = 21

        tailSize = min(65536, self.fileSize)
        self.fPtr.seek(-tailSize, os.SEEK_END)
        tail = self.fPtr.read(tailSize)

        print('[+] Scanning for PyInstaller cookie structure...')

        sizes_to_try = [88, 24]
        for size in sizes_to_try:
            if self.fileSize < size:
                continue
            pos = self.fileSize - size
            self.fPtr.seek(pos, os.SEEK_SET)
            data = self.fPtr.read(size)
            if len(data) == size and self._validate_cookie(data, pos, size):
                self.cookiePos = pos
                self.pyinstVer = 21 if size >= 88 else 20
                break
        else:
            print('[+] Standard cookie positions failed, scanning tail...')
            for offset_from_end in range(tailSize - 24):
                buf_start = tailSize - offset_from_end - 88
                if buf_start >= 0:
                    pos = self.fileSize - tailSize + buf_start
                    chunk = tail[buf_start:buf_start + 88]
                    if self._validate_cookie(chunk, pos, 88):
                        self.cookiePos = pos
                        self.pyinstVer = 21
                        break

                buf_start = tailSize - offset_from_end - 24
                if buf_start >= 0:
                    pos = self.fileSize - tailSize + buf_start
                    chunk24 = tail[buf_start:buf_start + 24]
                    if self._validate_cookie(chunk24, pos, 24):
                        self.cookiePos = pos
                        self.pyinstVer = 20
                        break

        if self.cookiePos == -1:
            print('[!] Error: Could not find a valid PyInstaller cookie')
            return False

        print('[+] PyInstaller cookie found at offset: 0x{0:x}'.format(self.cookiePos))
        if self.pyinstVer == 21:
            print('[+] Pyinstaller version: 2.1+')
        else:
            print('[+] Pyinstaller version: 2.0')

        print('')
        print('[+] === pyc Magic Detection ===')
        self._detectPycMagic()
        print('[+] === End Detection ===')
        print('')

        return True

    def getCArchiveInfo(self):
        print('[+] Reading CArchive info...')
        try:
            if self.pyinstVer == 20:
                self.fPtr.seek(self.cookiePos, os.SEEK_SET)
                (magic, lengthofPackage, toc, tocLen, pyver) = \
                struct.unpack('!8siiii', self.fPtr.read(self.PYINST20_COOKIE_SIZE))

            elif self.pyinstVer == 21:
                self.fPtr.seek(self.cookiePos, os.SEEK_SET)
                (magic, lengthofPackage, toc, tocLen, pyver, pylibname) = \
                struct.unpack('!8sIIii64s', self.fPtr.read(self.PYINST21_COOKIE_SIZE))

        except:
            print('[!] Error : The file is not a pyinstaller archive')
            return False

        self.pymaj, self.pymin = (pyver//100, pyver%100) if pyver >= 100 else (pyver//10, pyver%10)
        print('[+] Python version from cookie: {0}.{1}'.format(self.pymaj, self.pymin))

        if self.pycMagic == b'\0' * 4:
            version_key = (self.pymaj, self.pymin)
            if version_key in self.PYC_MAGIC_MAP:
                self.pycMagic = self.PYC_MAGIC_MAP[version_key]
                print('[+] pyc magic set from cookie version: {0} -> {1}'.format(
                    version_key, repr(self.pycMagic)))
            else:
                print('[!] Warning: Could not set pyc magic from cookie version {0}'.format(version_key))

        tailBytes = self.fileSize - self.cookiePos - (self.PYINST20_COOKIE_SIZE if self.pyinstVer == 20 else self.PYINST21_COOKIE_SIZE)
        self.overlaySize = lengthofPackage + tailBytes
        self.overlayPos = self.fileSize - self.overlaySize
        self.tableOfContentsPos = self.overlayPos + toc
        self.tableOfContentsSize = tocLen

        print('[+] Length of package: {0} bytes'.format(lengthofPackage))
        print('[+] Overlay position: 0x{0:x}'.format(self.overlayPos))
        print('[+] TOC position: 0x{0:x}, size: {1} bytes'.format(self.tableOfContentsPos, self.tableOfContentsSize))
        return True

    def parseTOC(self):
        self.fPtr.seek(self.tableOfContentsPos, os.SEEK_SET)
        self.tocList = []
        parsedLen = 0

        while parsedLen < self.tableOfContentsSize:
            (entrySize, ) = struct.unpack('!i', self.fPtr.read(4))
            nameLen = struct.calcsize('!iIIIBc')

            (entryPos, cmprsdDataSize, uncmprsdDataSize, cmprsFlag, typeCmprsData, name) = \
            struct.unpack( \
                '!IIIBc{0}s'.format(entrySize - nameLen), \
                self.fPtr.read(entrySize - 4))

            try:
                name = name.decode("utf-8").rstrip("\0")
            except UnicodeDecodeError:
                newName = str(uniquename())
                print('[!] Warning: File name {0} contains invalid bytes. Using random name {1}'.format(name, newName))
                name = newName

            if name.startswith("/"):
                name = name.lstrip("/")

            if len(name) == 0:
                name = str(uniquename())
                print('[!] Warning: Found an unamed file in CArchive. Using random name {0}'.format(name))

            self.tocList.append(
                                CTOCEntry(
                                    self.overlayPos + entryPos,
                                    cmprsdDataSize,
                                    uncmprsdDataSize,
                                    cmprsFlag,
                                    typeCmprsData,
                                    name
                                ))

            parsedLen += entrySize
        print('[+] Found {0} files in CArchive'.format(len(self.tocList)))

    def _writeRawData(self, filepath, data):
        nm = filepath.replace('\\', os.path.sep).replace('/', os.path.sep).replace('..', '__')
        nmDir = os.path.dirname(nm)
        if nmDir != '' and not os.path.exists(nmDir):
            os.makedirs(nmDir)

        with open(nm, 'wb') as f:
            f.write(data)

    def extractFiles(self):
        print('[+] Beginning extraction...please standby')
        print('[+] Current pycMagic: {0} (hex: {1})'.format(
            repr(self.pycMagic),
            ' '.join('{:02x}'.format(b) for b in self.pycMagic)))
        extractionDir = os.path.join(os.getcwd(), os.path.basename(self.filePath) + '_extracted')

        if not os.path.exists(extractionDir):
            os.mkdir(extractionDir)

        os.chdir(extractionDir)

        for entry in self.tocList:
            self.fPtr.seek(entry.position, os.SEEK_SET)
            data = self.fPtr.read(entry.cmprsdDataSize)

            if entry.cmprsFlag == 1:
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    print('[!] Error : Failed to decompress {0}'.format(entry.name))
                    continue
                assert len(data) == entry.uncmprsdDataSize

            if entry.typeCmprsData == b'd' or entry.typeCmprsData == b'o':
                continue

            basePath = os.path.dirname(entry.name)
            if basePath != '':
                if not os.path.exists(basePath):
                    os.makedirs(basePath)

            if entry.typeCmprsData == b's':
                print('[+] Possible entry point: {0}.pyc'.format(entry.name))
                if self.pycMagic == b'\0' * 4:
                    print('[!] pycMagic still zero, adding to barePycList')
                    self.barePycList.append(entry.name + '.pyc')
                self._writePyc(entry.name + '.pyc', data)

            elif entry.typeCmprsData == b'M' or entry.typeCmprsData == b'm':
                if len(data) >= 4 and data[2:4] == b'\r\n':
                    if self.pycMagic == b'\0' * 4:
                        self.pycMagic = data[0:4]
                        print('[+] pycMagic extracted from entry header: {0} (hex: {1})'.format(
                            repr(self.pycMagic),
                            ' '.join('{:02x}'.format(b) for b in self.pycMagic)))
                    self._writeRawData(entry.name + '.pyc', data)
                else:
                    if self.pycMagic == b'\0' * 4:
                        self.barePycList.append(entry.name + '.pyc')
                    self._writePyc(entry.name + '.pyc', data)

            else:
                self._writeRawData(entry.name, data)
                if entry.typeCmprsData == b'z' or entry.typeCmprsData == b'Z':
                    self._extractPyz(entry.name)

        print('[+] Final pycMagic: {0}'.format(repr(self.pycMagic)))
        print('[+] Bare pycs to fix: {0}'.format(len(self.barePycList)))

        self._fixBarePycs()

    def _fixBarePycs(self):
        if not self.barePycList:
            return
        print('[+] Fixing {0} bare pyc files with magic: {1}'.format(
            len(self.barePycList), repr(self.pycMagic)))
        for pycFile in self.barePycList:
            print('[+] Fixing: {0}'.format(pycFile))
            with open(pycFile, 'r+b') as pycFile:
                pycFile.write(self.pycMagic)

    def _writePyc(self, filename, data):
        with open(filename, 'wb') as pycFile:
            pycFile.write(self.pycMagic)
            if self.pymaj >= 3 and self.pymin >= 7:
                pycFile.write(b'\0' * 4)
                pycFile.write(b'\0' * 8)
            else:
                pycFile.write(b'\0' * 4)
                if self.pymaj >= 3 and self.pymin >= 3:
                    pycFile.write(b'\0' * 4)
            pycFile.write(data)

    def _extractPyz(self, name):
        dirName = name + '_extracted'
        if not os.path.exists(dirName):
            os.mkdir(dirName)

        with open(name, 'rb') as f:
            pyzMagic = f.read(4)
            assert pyzMagic == b'PYZ\0'

            pyzPycMagic = f.read(4)

            print('[+] PYZ archive pycMagic: {0} (hex: {1})'.format(
                repr(pyzPycMagic),
                ' '.join('{:02x}'.format(b) for b in pyzPycMagic)))

            if self.pycMagic == b'\0' * 4:
                self.pycMagic = pyzPycMagic
                print('[+] pycMagic updated from PYZ: {0}'.format(repr(self.pycMagic)))
            elif self.pycMagic != pyzPycMagic:
                print('[!] Warning: PYZ magic {0} differs from current magic {1}'.format(
                    repr(pyzPycMagic), repr(self.pycMagic)))
                self.pycMagic = pyzPycMagic
                print('[!] pycMagic updated to PYZ magic: {0}'.format(repr(self.pycMagic)))

            if self.pymaj != sys.version_info.major or self.pymin != sys.version_info.minor:
                print('[!] Warning: This script is running in a different Python version than the one used to build the executable.')
                print('[!] Please run this script in Python {0}.{1} to prevent extraction errors during unmarshalling'.format(self.pymaj, self.pymin))
                print('[!] Skipping pyz extraction')
                return

            (tocPosition, ) = struct.unpack('!i', f.read(4))
            f.seek(tocPosition, os.SEEK_SET)

            try:
                toc = marshal.load(f)
            except:
                print('[!] Unmarshalling FAILED. Cannot extract {0}. Extracting remaining files.'.format(name))
                return

            print('[+] Found {0} files in PYZ archive'.format(len(toc)))

            if type(toc) == list:
                toc = dict(toc)

            for key in toc.keys():
                (ispkg, pos, length) = toc[key]
                f.seek(pos, os.SEEK_SET)
                fileName = key

                try:
                    fileName = fileName.decode('utf-8')
                except:
                    pass

                fileName = fileName.replace('..', '__').replace('.', os.path.sep)

                if ispkg == 1:
                    filePath = os.path.join(dirName, fileName, '__init__.pyc')
                else:
                    filePath = os.path.join(dirName, fileName + '.pyc')

                fileDir = os.path.dirname(filePath)
                if not os.path.exists(fileDir):
                    os.makedirs(fileDir)

                try:
                    data = f.read(length)
                    data = zlib.decompress(data)
                except:
                    print('[!] Error: Failed to decompress {0}, probably encrypted. Extracting as is.'.format(filePath))
                    open(filePath + '.encrypted', 'wb').write(data)
                else:
                    self._writePyc(filePath, data)


def main():
    if len(sys.argv) < 2:
        print('[+] Usage: pyinstxtractor.py <filename>')

    else:
        arch = PyInstArchive(sys.argv[1])
        if arch.open():
            if arch.checkFile():
                if arch.getCArchiveInfo():
                    arch.parseTOC()
                    arch.extractFiles()
                    arch.close()
                    print('[+] Successfully extracted pyinstaller archive: {0}'.format(sys.argv[1]))
                    print('')
                    print('You can now use a python decompiler on the pyc files within the extracted directory')
                    return

            arch.close()


if __name__ == '__main__':
    main()
