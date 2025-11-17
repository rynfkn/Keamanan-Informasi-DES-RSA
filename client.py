import socket
import threading
import base64
import json
import random
import string
import sys
from DES import encrypt_text, decrypt_text
from RSA import RSA

class Client:
    def __init__(self, host='127.0.0.1', port=1234):
        self.host = host
        self.port = port
        self.client_socket = None
        self.des_key = None
        self.server_public_key = None
        self.running = False
        
        self.rsa = RSA(key_size=512)
        self.client_public_key = None
        self.client_private_key = None
    
    # Connect to server dengan RSA key exchange
    def connect(self):
        try:
            # Generate RSA key pair untuk client
            print("[*] Generating client RSA key pair...")
            self.client_public_key, self.client_private_key = self.rsa.generate_keypair()
            
            # Step 1: Connect ke server
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((self.host, self.port))
            print(f"\n[+] Connected to server {self.host}:{self.port}")
            
            # Step 2: Request public key dari server
            print("[*] Requesting RSA public key from server...")
            request = {
                'action': 'get_public_key'
            }
            self.client_socket.send(json.dumps(request).encode('utf-8'))
            
            # Receive public key
            response = self.client_socket.recv(4096).decode('utf-8')
            response_data = json.loads(response)
            
            if response_data.get('action') == 'public_key_response':
                self.server_public_key = RSA.dict_to_public_key(
                    response_data.get('public_key')
                )
                print(f"[+] Received server's RSA public key")
            
            # Step 3: Request shared DES key dari server
            print("[*] Requesting shared DES key from server...")
            des_key_request = {
                'action': 'request_des_key',
                'client_public_key': RSA.public_key_to_dict(self.client_public_key)
            }
            self.client_socket.send(json.dumps(des_key_request).encode('utf-8'))
            
            # Receive encrypted DES key
            des_key_response = self.client_socket.recv(4096).decode('utf-8')
            des_key_data = json.loads(des_key_response)
            
            if des_key_data.get('status') == 'success':
                # Decrypt DES key dengan client private key
                encrypted_des_key_b64 = des_key_data.get('encrypted_des_key')
                encrypted_des_key = base64.b64decode(encrypted_des_key_b64)
                
                decrypted_des_key = self.rsa.decrypt(encrypted_des_key, self.client_private_key)
                self.des_key = decrypted_des_key.decode('utf-8')
                
                print(f"[+] Received and decrypted shared DES key: {self.des_key}")
                print(f"\n{'='*60}")
                print(f"  SECURE CHANNEL ESTABLISHED")
                print(f"  Using Shared DES Key: {self.des_key}")
                print(f"{'='*60}\n")
                
                self.running = True
                
                # Start thread untuk receive messages
                receive_thread = threading.Thread(target=self.receive_message)
                receive_thread.daemon = True
                receive_thread.start()
                
                return True
            else:
                print("[!] Failed to receive DES key")
                return False
                
        except Exception as e:
            print(f"[!] FAILED CONNECTING TO SERVER: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    # Receive message dari server
    def receive_message(self):
        while self.running:
            try:
                data = self.client_socket.recv(4096)
                if not data:
                    break

                message_data = json.loads(data.decode('utf-8'))

                if message_data.get('type') == 'system':
                    print(f"\n{'='*60}")
                    print(f"[SYSTEM] {message_data.get('message')}")
                    print(f"{'='*60}")
                    print("> ", end='', flush=True)
                    continue
                
                # Receive encrypted message dan decrypt
                elif message_data.get('type') == 'message':
                    encrypted_text = message_data.get('encrypted_text', '')
                    sender = message_data.get('sender', 'Unknown')
                    
                    try:
                        # Decrypt menggunakan shared DES key
                        decrypted = decrypt_text(encrypted_text, self.des_key.encode('utf-8'))
                        
                        print(f"\n{'─'*60}")
                        print(f"[FROM] {sender}")
                        print(f"[ENCRYPTED] {encrypted_text[:50]}..." if len(encrypted_text) > 50 else f"[ENCRYPTED] {encrypted_text}")
                        print(f"[MESSAGE] {decrypted}")
                        print(f"{'─'*60}")
                        print("> ", end='', flush=True)
                    except Exception as e:
                        print(f"\n[!] Failed to decrypt message: {e}")
                        print("> ", end='', flush=True)

            except Exception as e:
                if self.running:
                    print(f"\n[!] ERROR RECEIVING MESSAGE: {e}")
                break

        print("\n[!] LOST CONNECTION TO SERVER")
    
    # Send message
    def send_message(self, plaintext):
        try:
            # Encrypt dengan shared DES key
            encrypted = encrypt_text(plaintext, self.des_key.encode('utf-8'))
            
            message_data = {
                'type': 'message',
                'encrypted_text': encrypted
            }

            # Send ke server
            message_json = json.dumps(message_data)
            self.client_socket.send(message_json.encode('utf-8'))

        except Exception as e:
            print(f"[!] FAILED SENDING MESSAGE: {e}")


    def start_chat(self):
        print("[*] You can start chatting now!")
        print("[*] Type 'quit' or 'exit' to leave")
        print("[*] All messages are encrypted with DES\n")
        
        try:
            while self.running:
                message = input("> ")
                
                if message.lower() in ['quit', 'exit']:
                    print(f"[*] EXITING THE CHAT...")
                    break
                
                if message.strip():
                    self.send_message(message)
                    
        except KeyboardInterrupt:
            print(f"\n[*] CHAT STOPPED")
        finally:
            self.disconnect()

    def disconnect(self):
        self.running = False
        if self.client_socket:
            try:
                self.client_socket.close()
            except:
                pass
        print("[✓] Disconnected from server")

def main():
    print("=" * 50)
    print("    DES CHAT CLIENT WITH RSA KEY DISTRIBUTION")
    print("=" * 50)

    input_host = input("ENTER HOST (default=127.0.0.1) >> ").strip() or "127.0.0.1"
    input_port = input("ENTER PORT (default=1234) >> ").strip() or "1234"

    try:
        port_num = int(input_port)
        if not (0 < port_num < 65536):
            raise ValueError("Invalid port range")
    except ValueError as e:
        print(f"[!] INVALID PORT: {e}")
        sys.exit(1)
    
    client = Client(host=input_host, port=port_num)
    
    if client.connect():
        client.start_chat()

if __name__ == '__main__':
    main()