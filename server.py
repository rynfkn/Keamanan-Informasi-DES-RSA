import socket
import threading
import json
import string
import random
import base64
import sys
from RSA import RSA

class Server:
    def __init__(self, host='0.0.0.0', port=1234, rsa_key_size=1024):
        self.host = host
        self.port = port
        self.clients = []
        self.server_socket = None

        self.shared_des_key = self.generate_shared_des_key()

        self.rsa = RSA(key_size=rsa_key_size)
        self.public_key, self.private_key = self.rsa.generate_keypair()

    def generate_shared_des_key(self):
        characters = string.ascii_letters + string.digits
        key = ''.join(random.choice(characters) for _ in range(8))
        print(f"\n[*] SHARED DES KEY GENERATED: {key}")
        print(f"[*] All clients will use this key for communication\n")
        return key
    
    # Start server
    def start(self):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)

        self.server_socket.settimeout(1.0)

        print(f"{'='*60}")
        print(f"SERVER IS RUNNING ON {self.host}:{self.port}")
        print(f"RSA PUBLIC KEY READY FOR DISTRIBUTION")
        print(f"SHARED DES KEY: {self.shared_des_key}")
        print(f"{'='*60}")
        print(f"WAITING FOR CLIENTS TO CONNECT...\n")

        try:
            while True:
                try:
                    client_socket, address = self.server_socket.accept()
                    print(f"[+] NEW CONNECTION FROM: {address}")

                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, address)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                except socket.timeout:
                    continue

        except KeyboardInterrupt:
            print("\n[!] SERVER IS STOPPING...")
        finally:
            self.stop()
    
    def handle_client(self, client_socket, address):
        try:
            request = client_socket.recv(1024).decode('utf-8')
            request_data = json.loads(request)
            
            if request_data.get('action') == 'get_public_key':
                print(f"[*] Client {address} requesting public key")
                
                public_key_data = {
                    'action': 'public_key_response',
                    'public_key': RSA.public_key_to_dict(self.public_key)
                }
                client_socket.send(json.dumps(public_key_data).encode('utf-8'))
                print(f"[+] Public key sent to {address}")
            
            des_key_request = client_socket.recv(4096).decode('utf-8')
            des_key_request_data = json.loads(des_key_request)
            
            if des_key_request_data.get('action') == 'request_des_key':
                print(f"[*] Client {address} requesting shared DES key")
                
                client_public_key_dict = des_key_request_data.get('client_public_key')
                client_public_key = RSA.dict_to_public_key(client_public_key_dict)
                
                des_key_bytes = self.shared_des_key.encode('utf-8')
                encrypted_des_key = self.rsa.encrypt(des_key_bytes, client_public_key)
                encrypted_des_key_b64 = base64.b64encode(encrypted_des_key).decode('utf-8')
                
                response = {
                    'action': 'des_key_response',
                    'encrypted_des_key': encrypted_des_key_b64,
                    'status': 'success'
                }
                client_socket.send(json.dumps(response).encode('utf-8'))
                
                print(f"[+] Encrypted shared DES key sent to {address}")
                
                client_name = f"Client-{address[0]}:{address[1]}"
                self.clients.append((client_socket, address, client_name))
                print(f"[+] Client {address} registered")
                
                self.broadcast_message({
                    'type': 'system',
                    'message': f'{client_name} has joined the chat'
                }, exclude_socket=client_socket)
            
            while True:
                data = client_socket.recv(4096)
                if not data:
                    break

                message_data = json.loads(data.decode('utf-8'))
                
                sender_name = None
                for sock, addr, name in self.clients:
                    if sock == client_socket:
                        sender_name = name
                        break
                
                message_data['sender'] = sender_name or "Unknown"
                
                self.broadcast_message(message_data, exclude_socket=None)

        except Exception as e:
            print(f"[!] ERROR WITH CLIENT {address}: {e}")
        finally:
            client_name = None
            for sock, addr, name in self.clients:
                if sock == client_socket:
                    client_name = name
                    break
            
            self.remove_client(client_socket)
            print(f"[-] CLIENT {address} DISCONNECTED")
            
            if client_name:
                self.broadcast_message({
                    'type': 'system',
                    'message': f'{client_name} has left the chat'
                }, exclude_socket=None)


    def broadcast_message(self, message_data, exclude_socket=None):
        disconnected = []
        for client_socket, address, key in self.clients:
            if client_socket != exclude_socket:
                try:
                    message_json = json.dumps(message_data)
                    client_socket.send(message_json.encode('utf-8'))
                except:
                    disconnected.append(client_socket)
        
        for sock in disconnected:
            self.remove_client(sock)

    def remove_client(self, client_socket):
        self.clients = [
            (sock, addr, key) for sock, addr, key in self.clients 
            if sock != client_socket
        ]
        client_socket.close()

    def stop(self):
        for client_socket, _, _ in  self.clients:
            client_socket.close()
        
        if self.server_socket:
            self.server_socket.close()
            

if __name__ == '__main__':
    print("=" * 50)
    print("     DES CHAT SERVER WITH RSA KEY DISTRIBUTION")
    print("=" * 50)

    input_host = input("ENTER HOST (default=0.0.0.0) >> ").strip() or "0.0.0.0"
    input_port = input("ENTER PORT (default=1234) >> ").strip() or "1234"
    input_rsa_size = input("ENTER RSA KEY SIZE (default=1024) >> ").strip() or "1024"

    try:
        port_num = int(input_port)
        if not (0 < port_num < 65536):
            raise ValueError("Invalid port range")
        
        rsa_size = int(input_rsa_size)
        if rsa_size < 512:
            raise ValueError("RSA key size must be at least 512 bits")
            
    except ValueError as e:
        print(f"[!] INVALID INPUT: {e}")
        sys.exit(1)

    server = Server(host=input_host, port=port_num, rsa_key_size=rsa_size)
    server.start()