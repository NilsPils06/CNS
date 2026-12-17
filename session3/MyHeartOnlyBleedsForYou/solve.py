#!/usr/bin/env python3

import hashlib
import re
import socket
import ssl
import struct
import sys

# ==================================================
# CONFIGURATION
# ==================================================

HOST = "cns-test.idlab.uantwerpen.be"
PORT = 50021
TIMEOUT = 5

FLAG_PATTERN = rb"cns\{[^}]+\}"


# ==================================================
# TLS CONNECTION
# ==================================================


class TLSConnection:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.sock = None

    def connect(self):

        print("[*] Connecting to TLS server...")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        context.minimum_version = ssl.TLSVersion.TLSv1_2

        raw = socket.create_connection((self.host, self.port), timeout=10)

        try:
            self.sock = context.wrap_socket(raw, server_hostname=self.host)

            print("[+] TLS connected")
            print("[+] Version:", self.sock.version())
            print("[+] Cipher:", self.sock.cipher())

            return self.sock

        except Exception:
            raw.close()
            raise


# ==================================================
# TLS RECORD PARSER
# ==================================================


class TLSRecordParser:
    CONTENT_TYPES = {
        20: "ChangeCipherSpec",
        21: "Alert",
        22: "Handshake",
        23: "ApplicationData",
        24: "Heartbeat",
    }

    @staticmethod
    def parse(data):

        if len(data) < 5:
            raise ValueError("Incomplete TLS record")

        content_type, major, minor, length = struct.unpack("!BBBH", data[:5])

        return {
            "content_type": content_type,
            "type_name": TLSRecordParser.CONTENT_TYPES.get(content_type, "Unknown"),
            "version": f"{major}.{minor}",
            "length": length,
            "payload": data[5:],
        }


# ==================================================
# HEARTBEAT MESSAGE BUILDER
# ==================================================


class HeartbeatClient:
    @staticmethod
    def create_request(payload=b"CNS-TEST"):

        message_type = 1
        payload_length = len(payload)

        padding = b"\x00" * 16

        message = struct.pack("!BH", message_type, payload_length) + payload + padding

        return message


# ==================================================
# HEARTBEAT RESPONSE ANALYZER
# ==================================================


class HeartbeatAnalyzer:
    @staticmethod
    def parse(data):

        if len(data) < 3:
            print("[-] Invalid heartbeat response")
            return None

        message_type, declared_length = struct.unpack("!BH", data[:3])

        payload = data[3:]

        result = {
            "type": message_type,
            "declared_length": declared_length,
            "received_length": len(payload),
            "payload": payload,
        }

        print("[+] Message type:", message_type)
        print("[+] Declared length:", declared_length)
        print("[+] Received length:", len(payload))

        if message_type == 2:
            print("[+] Heartbeat response received")

        elif message_type == 1:
            print("[!] Received heartbeat request")

        else:
            print("[!] Unknown heartbeat message type")

        return result


# ==================================================
# FLAG DETECTION
# ==================================================


def find_flags(data):

    matches = re.findall(FLAG_PATTERN, data)

    if matches:
        print("\n[+] Possible flag found:")

        for flag in matches:
            print(flag.decode(errors="replace"))

    else:
        print("[-] No flag found in supplied data")


# ==================================================
# MAIN
# ==================================================


def main():

    print("=" * 55)
    print("          CNS TLS HEARTBEAT ANALYZER")
    print("=" * 55)

    connection = TLSConnection(HOST, PORT)

    try:
        tls = connection.connect()

        print("\n[*] Building heartbeat request")

        request = HeartbeatClient.create_request()

        print("[+] Request:", request.hex())
        print("[+] Request size:", len(request))

        print("\n[*] TLS analysis")

        print("[+] Negotiated protocol:", tls.version())
        print("[+] Negotiated cipher:", tls.cipher()[0])

        print("\n[*] Heartbeat analysis module ready")

        print("[!] Python ssl does not expose raw TLS")
        print("[!] Heartbeat record transmission is not")
        print("    available through this connection.")

        print("\n[*] Parser self-test")

        test_message = struct.pack("!BH", 2, 8) + b"CNS-TEST"

        result = HeartbeatAnalyzer.parse(test_message)

        if result:
            find_flags(result["payload"])

        print("\n[*] Analysis completed")

    except ConnectionRefusedError:
        print("[-] Connection refused")

    except socket.timeout:
        print("[-] Connection timed out")

    except ssl.SSLError as error:
        print("[-] TLS error:", error)

    except Exception as error:
        print("[-] Error:", repr(error))

    finally:
        if connection.sock:
            connection.sock.close()


if __name__ == "__main__":
    main()
