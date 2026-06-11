#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TCP Reverse Client
运行环境：Windows
功能：读取文件，随机分块，发送给服务器获取反转结果
生成 run_log.txt 记录所有报文收发
报文格式：
    - INIT:     Type(2B) + N(4B)
    - AGREE:    Type(2B)
    - REQUEST:  Type(2B) + Length(4B) + Data
    - ANSWER:   Type(2B) + Length(4B) + ReverseData
"""

import socket  # 网络通信
import sys  # 命令行参数处理
import struct  # 二进制数据打包解包
import random  # 随机数生成
import time  # 时间戳
import os  # 文件路径检查

# 报文类型常量
TYPE_INIT = 1  # 初始化报文
TYPE_AGREE = 2  # 同意报文
TYPE_REQUEST = 3  # 请求反转报文
TYPE_ANSWER = 4  # 应答反转报文

log_file = None  # 全局日志文件对象


def log_event(event, detail=""):
    """记录日志到 run_log.txt，精确到毫秒"""
    now = time.localtime()
    ms = int((time.time() - int(time.time())) * 1000)
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S", now) + f".{ms:03d}"
    log_line = f"[{timestamp}] {event} {detail}"
    print(log_line)  # 输出到终端
    if log_file:
        log_file.write(log_line + "\n")
        log_file.flush()  # 立即写入磁盘


class ReverseClient:
    """TCP反转客户端"""

    def __init__(self, server_ip, server_port):
        """初始化客户端参数"""
        self.server_ip = server_ip  # 服务器IP地址
        self.server_port = server_port  # 服务器端口号
        self.sock = None  # Socket对象

    def connect(self):
        """建立TCP连接到服务器"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.server_ip, self.server_port))
        log_event("TCP连接建立", f"{self.server_ip}:{self.server_port}")

    def close(self):
        """关闭TCP连接"""
        if self.sock:
            self.sock.close()    # 发送FIN包，关闭连接
            log_event("TCP连接关闭", "")

    def read_file(self, path):
        """以二进制模式读取文件内容"""
        with open(path, 'rb') as f:
            return f.read()

    def generate_chunks(self, file_size, lmin, lmax, seed=None):
        """
        分块算法 - 验收重点
        算法：剩余字节 > lmax 时随机生成[lmin,lmax]的块大小
              剩余字节 <= lmax 时作为最后一块
        位置：此函数
        """
        if seed is not None:
            random.seed(seed)  # 固定随机序列，保证可重复

        chunks = []  # 存储每块大小
        remaining = file_size  # 剩余未分配字节数

        while remaining > 0:
            if remaining <= lmax:  # 最后一块
                chunks.append(remaining)
                break
            chunk = random.randint(lmin, lmax)
            chunks.append(chunk)
            remaining -= chunk

        return chunks

    def recv_all(self, n):
        """
        循环接收直到收够n字节
        原因：TCP是流式协议，单次recv可能收不完整
        """
        data = b''
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:  # 连接已关闭
                return None
            data += chunk
        return data

    def run(self, filepath, lmin, lmax, seed=None):
        """客户端主流程"""
        # 1. 读取文件
        file_data = self.read_file(filepath)
        file_size = len(file_data)
        log_event("读取文件", f"{filepath}, 大小={file_size}字节")

        # 2. 生成分块
        chunks = self.generate_chunks(file_size, lmin, lmax, seed)
        N = len(chunks)
        log_event("分块计算", f"Lmin={lmin}, Lmax={lmax}, seed={seed}, N={N}")

        # 打印分块信息
        print("\n" + "=" * 60)
        print("分块信息（验收用）")
        print("=" * 60)
        offset = 0
        for i, size in enumerate(chunks, 1):
            print(f"块{i}: {size}字节 (字节范围: {offset} ~ {offset + size - 1})")
            log_event("分块详情", f"块{i}: {size}字节 (范围:{offset}~{offset + size - 1})")
            offset += size
        print("=" * 60 + "\n")

        # 3. 连接服务器
        self.connect()

        # 4. 发送INIT报文: Type(2B) + N(4B)
        self.sock.send(struct.pack('!HI', TYPE_INIT, N))
        log_event("发送报文", f"INIT (Type={TYPE_INIT}, N={N})")

        # 5. 接收AGREE报文: Type(2B)
        agree = self.recv_all(2)
        if not agree:
            log_event("接收失败", "未收到AGREE")
            return
        agree_type = struct.unpack('!H', agree)[0]
        if agree_type != TYPE_AGREE:
            log_event("接收失败", f"期望AGREE({TYPE_AGREE})，收到{agree_type}")
            return
        log_event("接收报文", f"AGREE (Type={TYPE_AGREE})")

        # 6. 分块发送
        reversed_chunks = []
        offset = 0

        for i, size in enumerate(chunks, 1):
            chunk_data = file_data[offset:offset + size]

            # 发送REQUEST报文: Type(2B) + Length(4B) + Data
            msg = struct.pack('!HI', TYPE_REQUEST, len(chunk_data)) + chunk_data
            self.sock.send(msg)
            log_event("发送报文", f"REQUEST (Type={TYPE_REQUEST}), 块{i}, {size}字节")

            # 接收ANSWER报文: Type(2B) + Length(4B) + ReverseData
            header = self.recv_all(6)  # Type(2) + Length(4)
            if not header:
                log_event("接收失败", f"块{i}未收到ANSWER头")
                return
            ans_type, data_len = struct.unpack('!HI', header)
            if ans_type != TYPE_ANSWER:
                log_event("接收失败", f"期望ANSWER({TYPE_ANSWER})，收到{ans_type}")
                return
            reversed_data = self.recv_all(data_len)
            if reversed_data is None:
                log_event("接收失败", f"块{i}数据接收失败")
                return
            reversed_chunks.append(reversed_data)
            log_event("接收报文", f"ANSWER (Type={TYPE_ANSWER}), 块{i}, {data_len}字节")

            # 要求8：在终端打印反转文本
            try:
                print(f"第{i}块：{reversed_data.decode('ascii')}")
            except UnicodeDecodeError:
                print(f"第{i}块：{reversed_data}")

            offset += size

        # 7. 保存完整反转文件
        full_reversed = b''.join(reversed_chunks)
        output_path = 'reversed_output.txt'
        with open(output_path, 'wb') as f:
            f.write(full_reversed)
        log_event("输出文件", f"{output_path}, {len(full_reversed)}字节")

        print(f"\n[完成] 完整反转文件: {output_path}")
        self.close()


def main():
    """命令行入口"""
    global log_file

    if len(sys.argv) < 6:
        print("=" * 60)
        print("使用方法")
        print("=" * 60)
        print("python reversetcpclient.py <服务器IP> <端口> <文件> <Lmin> <Lmax> [种子]")
        print()
        print("示例:")
        print("  python reversetcpclient.py 127.0.0.1 8888 input.txt 50 100")
        print("  python reversetcpclient.py 127.0.0.1 8888 input.txt 50 100 42")
        print("=" * 60)
        sys.exit(1)

    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])
    file_path = sys.argv[3]
    lmin = int(sys.argv[4])
    lmax = int(sys.argv[5])
    seed = int(sys.argv[6]) if len(sys.argv) > 6 else None

    if not os.path.exists(file_path):
        print(f"错误: 文件不存在 - {file_path}")
        sys.exit(1)

    # 打开日志文件
    log_file = open('run_log.txt', 'w', encoding='utf-8')
    log_event("程序启动", "客户端开始运行")
    log_event("参数", f"server={server_ip}:{server_port}, file={file_path}, Lmin={lmin}, Lmax={lmax}, seed={seed}")

    client = ReverseClient(server_ip, server_port)
    try:
        client.run(file_path, lmin, lmax, seed)
    except Exception as e:
        log_event("错误", str(e))
    finally:
        log_event("程序结束", "客户端退出")
        log_file.close()


if __name__ == '__main__':
    main()