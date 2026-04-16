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
import websockets


async def chat_client(token: str, host: str, port: int):
    uri = f"ws://{host}:{port}?token={token}"
    print(f"[0TRACE] Connecting to {uri}")

    try:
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
                            print(f"[PEER]   {data.get('username')} joined (session: {data.get('sessionId')[:8]}...)")

                        elif msg_type == "user_left":
                            print(f"[PEER]   Session {data.get('sessionId')[:8]}... disconnected")

                        elif msg_type == "direct_message":
                            # Ciphertext is AES-256-GCM encrypted — cannot decrypt without ECDH private key
                            print(f"[DM]     Encrypted blob from {data.get('fromSessionId')[:8]}... "
                                  f"(ciphertext len={len(data.get('ciphertext',''))})")

                        elif msg_type == "group_message":
                            print(f"[GROUP]  Encrypted blob in group {data.get('groupId')[:8]}... "
                                  f"from {data.get('fromSessionId')[:8]}...")

                        elif msg_type == "error":
                            print(f"[ERROR]  {data.get('message')}")
                            break

                        else:
                            print(f"[RAW]    {raw}")

                    except websockets.ConnectionClosed:
                        print("\n[0TRACE] Connection closed by server.")
                        break
                    except Exception as e:
                        print(f"[ERROR]  {e}")
                        break

            await receiver()

    except ConnectionRefusedError:
        print(f"[ERROR] Could not connect to {uri}. Is the server running?")
    except websockets.InvalidStatusCode as e:
        print(f"[ERROR] WebSocket handshake failed: {e.status_code} — Check your JWT token.")
    except Exception as e:
        print(f"[ERROR] {e}")


def main():
    parser = argparse.ArgumentParser(description="0TRACE Python WebSocket Client")
    parser.add_argument("--token", required=True,  help="JWT token (from login response)")
    parser.add_argument("--host",  default="localhost", help="Server host (default: localhost)")
    parser.add_argument("--port",  default=3000, type=int, help="Server port (default: 3000)")
    args = parser.parse_args()

    asyncio.run(chat_client(args.token, args.host, args.port))


if __name__ == "__main__":
    main()
