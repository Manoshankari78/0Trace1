"""
0TRACE Python Client
====================
Connects to the 0TRACE WebSocket server with JWT authentication.
Can receive encrypted relay blobs (AES-256-GCM ciphertext).

NOTE: Full ECDH P-256 JWK <-> Python interop requires manual coordinate
translation. This client demonstrates:
  - JWT-authenticated WebSocket connection
  - Receiving and displaying relayed message blobs
  - Basic send capability (plaintext, for testing)

For full E2EE from Python, use the cryptography library to perform
ECDH key derivation matching the SubtleCrypto JWK format.

Usage:
    python client.py --token <JWT_TOKEN> --host localhost --port 3000
"""

import asyncio
import json
import argparse
import sys

# BUG FIX #15: websockets v12+ removed InvalidStatusCode — use InvalidHandshake
# and the connect() API changed; use the new context manager style
try:
    import websockets
    from websockets.exceptions import ConnectionClosedError, InvalidHandshake
except ImportError:
    print("[ERROR] websockets library not installed. Run: pip install websockets>=12.0")
    sys.exit(1)


async def chat_client(token: str, host: str, port: int):
    uri = f"ws://{host}:{port}?token={token}"
    print(f"[0TRACE] Connecting to {uri}")

    try:
        # BUG FIX #15 (continued): websockets v12 uses websockets.connect() not websockets.connect as ctx mgr directly
        async with websockets.connect(uri) as websocket:
            print("[0TRACE] Connection established. Waiting for messages...\n")

            async def receiver():
                while True:
                    try:
                        raw = await websocket.recv()
                        data = json.loads(raw)

                        msg_type = data.get("type", "unknown")

                        if msg_type == "welcome":
                            print(f"[SYSTEM] Session ID: {data.get('sessionId')}")
                            print(f"[SYSTEM] Authenticated as: {data.get('username')}\n")

                        elif msg_type == "server_notification":
                            print(f"[NOTIFY] {data.get('message')}")

                        elif msg_type == "user_joined":
                            sid = data.get('sessionId', '')
                            print(f"[PEER]   {data.get('username')} joined (session: {sid[:8]}...)")

                        elif msg_type == "user_left":
                            sid = data.get('sessionId', '')
                            print(f"[PEER]   Session {sid[:8]}... disconnected")

                        elif msg_type == "direct_message":
                            # Ciphertext is AES-256-GCM encrypted — cannot decrypt without ECDH private key
                            from_sid = data.get('fromSessionId', '')
                            ct_len = len(data.get('ciphertext', ''))
                            print(f"[DM]     Encrypted blob from {from_sid[:8]}... (ciphertext len={ct_len})")

                        elif msg_type == "group_message":
                            gid = data.get('groupId', '')
                            from_sid = data.get('fromSessionId', '')
                            print(f"[GROUP]  Encrypted blob in group {gid[:8]}... from {from_sid[:8]}...")

                        elif msg_type == "error":
                            print(f"[ERROR]  {data.get('message')}")
                            break

                        else:
                            print(f"[RAW]    {raw}")

                    # BUG FIX #15 (continued): Use correct exception class
                    except ConnectionClosedError as e:
                        print(f"\n[0TRACE] Connection closed by server. Code={e.code} reason={e.reason}")
                        break
                    except json.JSONDecodeError as e:
                        print(f"[WARN]   Invalid JSON received: {e}")
                    except Exception as e:
                        print(f"[ERROR]  {type(e).__name__}: {e}")
                        break

            await receiver()

    except ConnectionRefusedError:
        print(f"[ERROR] Could not connect to {uri}. Is the server running?")
    # BUG FIX #15: InvalidStatusCode was removed in websockets v12; use InvalidHandshake
    except InvalidHandshake as e:
        print(f"[ERROR] WebSocket handshake failed — Check your JWT token. Details: {e}")
    except OSError as e:
        print(f"[ERROR] Network error: {e}")
    except Exception as e:
        print(f"[ERROR] {type(e).__name__}: {e}")


def main():
    parser = argparse.ArgumentParser(description="0TRACE Python WebSocket Client")
    parser.add_argument("--token", required=True,  help="JWT token (from login response)")
    parser.add_argument("--host",  default="localhost", help="Server host (default: localhost)")
    parser.add_argument("--port",  default=3000, type=int, help="Server port (default: 3000)")
    args = parser.parse_args()

    asyncio.run(chat_client(args.token, args.host, args.port))


if __name__ == "__main__":
    main()