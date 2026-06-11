#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TCP Reverse Server
运行环境：Windows
功能：接收客户端分块数据，反转后返回，支持多客户端并发
报文格式：
    - INIT:     Type(2B) + N(4B)
    - AGREE:    Type(2B)
    - REQUEST:  Type(2B) + Length(4B) + Data
    - ANSWER:   Type(2B) + Length(4B) + ReverseData
"""

import socket  # 网络通信
import threading  # 多线程，支持并发
import struct  # 二进制数据打包解包

# 报文类型常量
TYPE_INIT = 1  # 初始化报文
TYPE_AGREE = 2  # 同意报文
TYPE_REQUEST = 3  # 请求反转报文
TYPE_ANSWER = 4  # 应答反转报文


class ReverseServer:
    """TCP反转服务器，支持多客户端并发"""

    def __init__(self, port=8888):
        """初始化服务器端口"""
        self.port = port

    def start(self):
        """启动服务器，开始监听"""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # SO_REUSEADDR: 允许立刻重用地址，避免"Address already in use"错误
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # bind到所有网络接口的指定端口
        server.bind(('0.0.0.0', self.port))
        # 监听，最大等待队列5
        server.listen(5)

        print(f"[Server] 启动，端口 {self.port}")

        while True:
            try:
                client, addr = server.accept()  # 阻塞等待连接
                print(f"[Server] 客户端连接: {addr}")
                # 为每个客户端创建独立线程（支持多客户端并发）
                t = threading.Thread(target=self.handle_client, args=(client, addr))
                t.start()
            except KeyboardInterrupt:
                print("\n[Server] 关闭")
                break
        server.close()

    def handle_client(self, client, addr):
        """处理单个客户端的请求"""
        try:
            # 1. 接收INIT报文: Type(2B) + N(4B)
            init_data = self.recv_all(client, 6)  # Type(2) + N(4) = 6字节
            if not init_data:
                return
            init_type, N = struct.unpack('!HI', init_data)
            if init_type != TYPE_INIT:
                return
            print(f"[Server] INIT: N={N}")

            # 2. 发送AGREE报文: Type(2B)
            client.send(struct.pack('!H', TYPE_AGREE))

            # 3. 循环处理每个数据块
            for i in range(1, N + 1):
                # 接收REQUEST头: Type(2B) + Length(4B)
                header = self.recv_all(client, 6)
                if not header:
                    break
                req_type, data_len = struct.unpack('!HI', header)
                if req_type != TYPE_REQUEST:
                    break

                # 接收数据
                data = self.recv_all(client, data_len)
                if not data:
                    break
                print(f"[Server] REQUEST 块{i}: {data_len}字节")

                # 反转数据
                reversed_data = data[::-1]

                # 发送ANSWER报文: Type(2B) + Length(4B) + ReverseData
                resp = struct.pack('!HI', TYPE_ANSWER, len(reversed_data)) + reversed_data
                client.send(resp)
                print(f"[Server] ANSWER 块{i}")

            print(f"[Server] 客户端{addr}完成")
        except Exception as e:
            print(f"[Server] 错误: {e}")
        finally:
            client.close()

    def recv_all(self, sock, n):
        """
        精确接收n字节数据
        原因：TCP是流式协议，单次recv可能收不完整
        """
        data = b''
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:  # 连接已关闭
                return None
            data += chunk
        return data


if __name__ == '__main__':
    import sys

    port = 8888
    #手动输入的其他端口：
    if len(sys.argv) > 1:
        port = int(sys.argv[1])
    ReverseServer(port).start()