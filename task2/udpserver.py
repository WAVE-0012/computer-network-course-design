#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UDP GBN服务端 - 标准Go-Back-N实现
学号后4位：2302

功能：
1. 接收客户端连接
2. 验证StudentID字段
3. 模拟丢包（20%概率）
4. GBN模式：只接收期望的序号，丢弃乱序包
5. 累积确认
6. 生成run_log.txt日志文件
"""

import socket
import struct
import random
import time

# ==================== 协议常量 ====================
TYPE_SYN = 1        # 连接请求
TYPE_SYN_ACK = 2    # 连接确认
TYPE_ACK = 3        # 确认报文
TYPE_DATA = 4       # 数据报文
TYPE_FIN = 5        # 断开连接

# ==================== 配置参数 ====================
LOSS_RATE = 0.2     # 丢包率 20%
SERVER_PORT = 9999  # 默认端口

# ==================== 学号信息 ====================
STUDENT_ID_LAST4 = 2302     # 学号后4位
# StudentID = 学号后4位 XOR 0x5A3C
STUDENT_ID_FIELD = STUDENT_ID_LAST4 ^ 0x5A3C   # 结果是 0x52C2

# ==================== 全局日志文件 ====================
log_file = None


def log_event(event, detail=""):
    """
    记录日志到run_log.txt，精确到毫秒
    """
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
    log_line = f"[{timestamp}] [SERVER] {event} {detail}"
    print(log_line)
    if log_file:
        log_file.write(log_line + "\n")
        log_file.flush()


class GBNServer:
    """GBN协议服务端"""

    def __init__(self, port=SERVER_PORT):
        self.port = port
        self.sock = None

    def simulate_loss(self, seq_num=None):
        """
        模拟丢包
        返回True表示丢弃该包（假装没收到）
        """
        drop = random.random() < LOSS_RATE
        if drop:
            seq_info = f"包{seq_num}" if seq_num is not None else ""
            log_event("丢包", f"{seq_info} 被丢弃")
        return drop

    def start(self):
        """
        启动服务端
        """
        global log_file
        # 打开日志文件（追加模式，因为可能有多个客户端）
        log_file = open('run_log.txt', 'a', encoding='utf-8')

        # 创建UDP套接字并绑定
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('0.0.0.0', self.port))

        log_event("=" * 60, "程序启动")
        log_event("程序启动", f"UDP GBN服务端，端口{self.port}")
        log_event("配置", f"丢包率={LOSS_RATE * 100}%")
        log_event("配置", "GBN模式: 丢弃乱序包，不缓存")
        print(f"[Server] 端口 {self.port}")
        print(f"[Server] 丢包率: {LOSS_RATE * 100}%")
        print(f"[Server] 模式: GBN（丢弃乱序包）\n")

        # 主循环，持续处理客户端连接
        while True:
            try:
                self.handle_connection()
            except KeyboardInterrupt:
                log_event("程序结束", "服务端关闭")
                print("\n[Server] 关闭")
                break

        self.sock.close()
        log_file.close()
    def handle_connection(self):
        """
        处理一个客户端连接
        包含：三次握手验证 + 数据传输
        """
        try:
            # ----- 第1步：接收SYN -----
            data, addr = self.sock.recvfrom(1024)

            if len(data) < 7:
                return

            type_field, student_id, seq = struct.unpack('!B H I', data[:7])
            if type_field != TYPE_SYN:
                return

            # ----- 第2步：验证StudentID -----
            # 规则：对收到的值再次 XOR 0x5A3C，检查结果是否是合法的4位整数(0-9999)
            verify_id = student_id ^ 0x5A3C
            if verify_id != STUDENT_ID_LAST4 or verify_id < 0 or verify_id > 9999:
                error_msg = f"StudentID验证失败: 收到0x{student_id:04X}, 验证后={verify_id} (应为{STUDENT_ID_LAST4})"
                log_event("拒绝", error_msg)
                print(f"[Server] 拒绝连接: {error_msg}")
                return  # 拒绝连接

            log_event("接收", f"SYN from {addr}, StudentID=0x{student_id:04X} (验证通过)")

            # ----- 第3步：发送SYN-ACK -----
            syn_ack = struct.pack('!B H I', TYPE_SYN_ACK, STUDENT_ID_FIELD, 0)
            self.sock.sendto(syn_ack, addr)
            log_event("发送", f"SYN-ACK to {addr}")

            # ----- 第4步：接收ACK -----
            self.sock.settimeout(5)
            data, _ = self.sock.recvfrom(1024)
            if data[0] != TYPE_ACK:
                log_event("错误", "三次握手ACK错误")
                return

            log_event("接收", f"ACK from {addr}")
            log_event("连接", f"与 {addr} 建立连接成功")

            # ----- 第5步：数据传输阶段（GBN模式）-----
            self.data_transfer_gbn(addr)

        except socket.timeout:
            log_event("超时", "等待SYN或ACK超时")
        except Exception as e:
            log_event("异常", str(e))

    def data_transfer_gbn(self, addr):
        """
        GBN数据传输模式
        核心：只接收期望的序号，丢弃乱序包
        """
        expected_seq = 0       # 期望收到的下一个序号
        last_ack_sent = -1     # 上次发送的ACK
        TOTAL_PACKETS = 30     # 与客户端保持一致

        while True:
            try:
                self.sock.settimeout(5)
                data, _ = self.sock.recvfrom(2048)

                if len(data) < 7:
                    continue

                type_field, seq_num, data_len = struct.unpack('!B I H', data[:7])

                # 处理断开连接
                if type_field == TYPE_FIN:
                    fin_ack = struct.pack('!B', TYPE_ACK)
                    self.sock.sendto(fin_ack, addr)
                    log_event("断开", f"FIN from {addr}，连接关闭")
                    break

                # 处理数据包
                if type_field == TYPE_DATA:
                    # 模拟丢包
                    if self.simulate_loss(seq_num):
                        continue

                    # ========== GBN核心逻辑 ==========
                    if seq_num == expected_seq:
                        # 按序到达，接收
                        log_event("接收", f"DATA 包{seq_num} 按序接收, {data_len}字节")

                        # 更新期望序号
                        expected_seq += 1

                        # 发送累积确认
                        ack_value = expected_seq - 1
                        ack_packet = struct.pack('!B I', TYPE_ACK, ack_value)
                        self.sock.sendto(ack_packet, addr)
                        last_ack_sent = ack_value
                        log_event("发送", f"ACK: ack={ack_value} (累积确认)")

                        # 检查是否全部完成
                        if expected_seq >= TOTAL_PACKETS:
                            log_event("完成", "所有30个包已按序接收")
                            break
                    else:
                        # ========== 乱序包：丢弃 ==========
                        log_event("丢弃", f"DATA 包{seq_num} 乱序，期望{expected_seq}，已丢弃")

                        # 重发上一次的ACK，提醒发送端（GBN优化）
                        if last_ack_sent >= 0:
                            ack_packet = struct.pack('!B I', TYPE_ACK, last_ack_sent)
                            self.sock.sendto(ack_packet, addr)
                            log_event("发送", f"重复ACK {last_ack_sent}（提醒发送端）")

            except socket.timeout:
                log_event("超时", "数据传输超时，等待客户端重传")
                break
            except Exception as e:
                log_event("异常", str(e))
                break


if __name__ == '__main__':
    server = GBNServer()
    server.start()