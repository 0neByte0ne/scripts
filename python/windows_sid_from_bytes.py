#!/usr/bin/env python3
import sys
import struct
import binascii


def parse_sid_from_bytes(data: bytes):
    """
    Parse a binary Windows SID structure.

    SID layout:
    Byte 0   : Revision
    Byte 1   : Sub-authority count
    Bytes 2-7: Identifier authority (big endian)
    Remaining: Sub-authorities (little endian DWORDs)
    """

    if len(data) < 8:
        raise ValueError("Input too short to contain a SID")

    revision = data[0]
    subauth_count = data[1]

    identifier_authority = int.from_bytes(data[2:8], byteorder="big")

    expected_length = 8 + (subauth_count * 4)

    if len(data) < expected_length:
        raise ValueError(
            f"Input too short for {subauth_count} sub-authorities"
        )

    subauthorities = []

    offset = 8
    for _ in range(subauth_count):
        subauth = struct.unpack("<I", data[offset:offset + 4])[0]
        subauthorities.append(subauth)
        offset += 4

    sid = f"S-{revision}-{identifier_authority}"

    for sa in subauthorities:
        sid += f"-{sa}"

    return sid, subauthorities


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <hex_string>")
        sys.exit(1)

    hex_input = sys.argv[1]

    # Remove optional prefixes
    hex_input = hex_input.replace("0x", "").replace("\\x", "")
    hex_input = hex_input.replace(" ", "").replace("b'", "").replace("'", "")

    try:
        raw = binascii.unhexlify(hex_input)
    except binascii.Error as e:
        print(f"Invalid hex input: {e}")
        sys.exit(1)

    try:
        sid, subauths = parse_sid_from_bytes(raw)

        print(f"SID: {sid}")

        if len(subauths) >= 1:
            domain_sid = "-".join(sid.split("-")[:-1])
            rid = subauths[-1]

            print(f"Domain-SID: {domain_sid}")
            print(f"RID: {rid}")
        else:
            print("No RID present")

    except Exception as e:
        print(f"Error parsing SID: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
