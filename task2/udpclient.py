#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UDP GBN客户端 - 标准Go-Back-N实现
学号后4位：2302

功能：
1. 命令行指定服务器IP和端口
2. 三次握手建立连接（模拟TCP）
3. 发送30个数据包，每包40-80字节随机
4. 滑动窗口（400字节）
5. GBN超时重传（重传base及之后所有包）
6. 动态RTT计算
7. 打印统计信息（丢包率、RTT统计）
8. 生成run_log.txt日志文件
"""

import socket
import sys
import struct
import random
import time
import pandas as pd

# ==================== 协议常量 ====================
TYPE_SYN = 1        # 连接请求
TYPE_SYN_ACK = 2    # 连接确认
TYPE_ACK = 3        # 确认报文
TYPE_DATA = 4       # 数据报文
TYPE_FIN = 5        # 断开连接

# ==================== 配置参数 ====================
WINDOW_SIZE = 400           # 发送窗口大小（字节）
MIN_DATA_SIZE = 40          # 每包最小字节数
MAX_DATA_SIZE = 80          # 每包最大字节数
INITIAL_TIMEOUT_MS = 300    # 初始超时时间（毫秒）
TOTAL_PACKETS = 30          # 总共发送30个包
MAX_RETRY = 3               # 三次握手最大重试次数

# ==================== 学号信息 ====================
STUDENT_ID_LAST4 = 2302     # 学号后4位
# StudentID = 学号后4位 XOR 0x5A3C
STUDENT_ID_FIELD = STUDENT_ID_LAST4 ^ 0x5A3C   # 结果是 0x52C2

# ==================== 全局日志文件 ====================
log_file = None


def log_event(event, detail=""):
    """
    记录日志到run_log.txt，精确到毫秒
    用于与Wireshark抓包时间戳对照
    """
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
    log_line = f"[{timestamp}] {event} {detail}"
    print(log_line)
    if log_file:
        log_file.write(log_line + "\n")
        log_file.flush()


class GBNClient:
    """GBN协议客户端"""

    def __init__(self, server_ip, server_port):
        self.server_addr = (server_ip, server_port)
        self.sock = None

        # GBN状态变量
        self.base = 0           # 窗口基序号（最早未确认的包）
        self.next_seq = 0       # 下一个要发送的序号
        self.packets = {}       # seq -> (data, start_byte, end_byte)
        self.send_times = {}    # seq -> 发送时间戳

        # 统计信息
        self.rtt_list = []      # 所有RTT值
        self.retrans_count = 0  # 重传次数（按包计）
        self.send_count = 0     # 实际发送次数
        self.timeout_ms = INITIAL_TIMEOUT_MS

        # 动态超时参数
        self.estimated_rtt = INITIAL_TIMEOUT_MS
        self.dev_rtt = 0

    def update_timeout(self, rtt_ms):
        """
        动态更新超时时间（使用TCP的RTO计算公式）
        公式: RTO = EstimatedRTT + 4 * DevRTT
        """
        alpha = 0.125
        beta = 0.25

        if self.estimated_rtt == INITIAL_TIMEOUT_MS:
            # 第一次测量
            self.estimated_rtt = rtt_ms
            self.dev_rtt = rtt_ms / 2
        else:
            # 后续测量
            diff = abs(rtt_ms - self.estimated_rtt)
            self.estimated_rtt = (1 - alpha) * self.estimated_rtt + alpha * rtt_ms
            self.dev_rtt = (1 - beta) * self.dev_rtt + beta * diff

        # 计算新的超时时间
        rto = self.estimated_rtt + 4 * self.dev_rtt
        # 限制在200ms~2000ms之间
        return max(200, min(2000, rto))

    def connect(self):
        """
        三次握手建立连接
        模拟TCP的SYN -> SYN-ACK -> ACK过程
        """
        log_event("连接", f"开始三次握手 -> {self.server_addr}")

        for attempt in range(MAX_RETRY):
            # ----- 第1步：发送SYN -----
            # 格式: Type(1) | StudentID(2) | Seq(4)
            syn_packet = struct.pack('!B H I', TYPE_SYN, STUDENT_ID_FIELD, 0)
            self.sock.sendto(syn_packet, self.server_addr)
            log_event("发送", f"SYN (StudentID=0x{STUDENT_ID_FIELD:04X})")

            # ----- 第2步：等待SYN-ACK -----
            self.sock.settimeout(self.timeout_ms / 1000)
            try:
                data, _ = self.sock.recvfrom(1024)
                if len(data) >= 7:
                    type_field, recv_id, seq = struct.unpack('!B H I', data[:7])
                    if type_field == TYPE_SYN_ACK:
                        log_event("接收", f"SYN-ACK (StudentID=0x{recv_id:04X})")

                        # ----- 第3步：发送ACK -----
                        ack_packet = struct.pack('!B', TYPE_ACK)
                        self.sock.sendto(ack_packet, self.server_addr)
                        log_event("发送", "ACK (三次握手完成)")
                        log_event("连接", "连接建立成功")
                        return True
            except socket.timeout:
                log_event("超时", f"三次握手超时，第{attempt + 1}/{MAX_RETRY}次重试")
                continue

        log_event("错误", "三次握手失败")
        return False

    def generate_packets(self):
        """
        生成30个数据包
        每包大小在40-80字节之间随机
        记录每包的起始字节和结束字节（用于打印"第x~y字节"）
        """
        total_bytes = 0
        for i in range(TOTAL_PACKETS):
            # 随机决定本包大小
            data_size = random.randint(MIN_DATA_SIZE, MAX_DATA_SIZE)
            # 生成测试数据：A-Z循环（便于观察）
            data = bytes([65 + (j % 26) for j in range(data_size)])
            # 计算字节范围
            start_byte = total_bytes
            end_byte = total_bytes + data_size - 1
            self.packets[i] = (data, start_byte, end_byte)
            total_bytes += data_size

            log_event("生成", f"包{i}: 大小={data_size}字节, 范围={start_byte}~{end_byte}")

        log_event("总数据", f"共{total_bytes}字节, {TOTAL_PACKETS}个包")
        return total_bytes

    def send_packet(self, seq_num):
        """
        发送单个数据包
        格式: Type(1) | Seq(4) | Length(2) | Data
        """
        data, start_byte, end_byte = self.packets[seq_num]
        # 构造报文
        packet = struct.pack('!B I H', TYPE_DATA, seq_num, len(data)) + data
        # 发送
        self.sock.sendto(packet, self.server_addr)
        # 记录发送时间
        self.send_times[seq_num] = time.time()
        self.send_count += 1

        log_event("发送", f"DATA 包{seq_num} ({start_byte}~{end_byte}, {len(data)}字节)")
        # 要求(6): 打印发送信息
        print(f"第{seq_num + 1}个（{start_byte}~{end_byte}字节）client端已经发送")

    def receive_ack(self):
        """
        接收ACK（非阻塞模式）
        GBN中ACK是累积确认，ACK=n表示0~n全部收到
        返回收到的确认序号，如果没有收到返回None
        """
        try:
            # 设置极短超时，非阻塞检查
            self.sock.settimeout(0.01)
            data, _ = self.sock.recvfrom(1024)

            if len(data) >= 5:
                type_field, ack_seq = struct.unpack('!B I', data[:5])
                if type_field == TYPE_ACK:
                    # 计算RTT（使用base包的发送时间）
                    if ack_seq >= self.base and self.base in self.send_times:
                        rtt_ms = (time.time() - self.send_times[self.base]) * 1000
                        self.rtt_list.append(rtt_ms)

                        # 动态更新超时时间
                        new_timeout = self.update_timeout(rtt_ms)
                        log_event("RTT", f"RTT={rtt_ms:.2f}ms, 超时更新: {self.timeout_ms:.0f}ms -> {new_timeout:.0f}ms")
                        self.timeout_ms = new_timeout

                        # 要求(4)a: 打印RTT和服务器系统时间
                        _, start_byte, end_byte = self.packets[self.base]
                        server_time = time.strftime("%H-%M-%S")
                        print(f"第{self.base + 1}个（{start_byte}~{end_byte}字节）server端已经收到，RTT={rtt_ms:.2f}ms, server时间={server_time}")
                        log_event("接收", f"ACK: ack={ack_seq}, RTT={rtt_ms:.2f}ms")

                    # GBN核心：收到ACK后，base滑动到 ack_seq + 1
                    # 因为累积确认意味着 0~ack_seq 全部收到
                    if ack_seq >= self.base:
                        old_base = self.base
                        self.base = ack_seq + 1
                        log_event("滑动", f"base: {old_base} -> {self.base}")
                        return ack_seq
        except socket.timeout:
            pass
        return None

    def check_retransmit(self):
        """
        GBN核心：超时后重传 base 到 next_seq-1 的所有包
        只检查base包是否超时，不遍历整个窗口
        """
        if self.base >= self.next_seq:
            return False

        current_time = time.time()
        timeout_sec = self.timeout_ms / 1000

        # 只检查base包
        send_time = self.send_times.get(self.base, 0)
        if send_time > 0 and current_time - send_time > timeout_sec:
            _, start_byte, end_byte = self.packets[self.base]
            log_event("超时", f"包{self.base}超时，GBN重传 {self.base}~{self.next_seq - 1}")

            # 重传整个窗口内的所有包
            for seq in range(self.base, self.next_seq):
                _, s, e = self.packets[seq]
                # 要求(6)b: 打印重传信息
                print(f"重传第{seq + 1}个（{s}~{e}字节）数据包")
                self.send_packet(seq)
                self.retrans_count += 1
            return True
        return False

    def send_all_data(self):
        """
        GBN滑动窗口发送所有数据
        核心逻辑：
        1. 窗口未满且还有数据 → 发送新包
        2. 收到ACK → 滑动窗口
        3. 超时 → 重传整个窗口
        """
        total_bytes = self.generate_packets()
        self.base = 0
        self.next_seq = 0
        window_bytes = 0  # 当前窗口已占用的字节数

        log_event("开始传输", f"窗口={WINDOW_SIZE}字节, 每包{MIN_DATA_SIZE}~{MAX_DATA_SIZE}字节随机")
        print(f"\n[Client] 发送 {TOTAL_PACKETS} 个包，窗口 {WINDOW_SIZE} 字节\n")

        while self.base < TOTAL_PACKETS:
            # ----- 阶段1：发送新包（窗口未满）-----
            while self.next_seq < TOTAL_PACKETS:
                data, _, _ = self.packets[self.next_seq]
                # 检查窗口是否有足够空间
                if window_bytes + len(data) <= WINDOW_SIZE:
                    self.send_packet(self.next_seq)
                    window_bytes += len(data)
                    self.next_seq += 1
                else:
                    break  # 窗口满了，等ACK

            # ----- 阶段2：接收ACK -----
            ack = self.receive_ack()
            if ack is not None:
                # 重新计算窗口字节数
                window_bytes = 0
                for seq in range(self.base, self.next_seq):
                    window_bytes += len(self.packets[seq][0])

            # ----- 阶段3：GBN重传检查 -----
            self.check_retransmit()

            # 短暂休眠，避免CPU空转
            time.sleep(0.005)

        log_event("完成", f"共发送{self.send_count}次（含重传），重传{self.retrans_count}次")

    def disconnect(self):
        """
        断开连接，发送FIN报文
        """
        log_event("断开", "发送FIN")
        fin_packet = struct.pack('!B', TYPE_FIN)
        self.sock.sendto(fin_packet, self.server_addr)

        # 等待FIN的ACK确认
        try:
            self.sock.settimeout(1)
            data, _ = self.sock.recvfrom(1024)
            if data and data[0] == TYPE_ACK:
                log_event("接收", "FIN-ACK，连接关闭")
        except socket.timeout:
            log_event("超时", "FIN-ACK未收到")

    def print_statistics(self):
        """
        打印汇总信息
        要求(8): 丢包率 + RTT统计
        """
        print("\n" + "=" * 60)
        print("【汇总信息】")
        print("=" * 60)

        # 丢包率 = 30 ÷ 实际发送次数
        # 实际发送次数包含重传，这个值越小说明丢包越少
        loss_rate = (TOTAL_PACKETS / self.send_count) * 100 if self.send_count > 0 else 0
        print(f"预期发送包数: {TOTAL_PACKETS}")
        print(f"实际发送次数: {self.send_count} (含重传)")
        print(f"重传次数: {self.retrans_count}")
        print(f"丢包率: {loss_rate:.2f}%")
        log_event("统计", f"丢包率={loss_rate:.2f}%")

        # RTT统计（使用pandas）
        if len(self.rtt_list) > 0:
            df = pd.Series(self.rtt_list)
            print(f"\nRTT统计 (ms):")
            print(f"  最大RTT: {df.max():.2f}")
            print(f"  最小RTT: {df.min():.2f}")
            print(f"  平均RTT: {df.mean():.2f}")
            print(f"  RTT标准差: {df.std():.2f}")

            log_event("统计",
                      f"RTT: max={df.max():.2f}ms, min={df.min():.2f}ms, "
                      f"avg={df.mean():.2f}ms, std={df.std():.2f}ms")

    def run(self):
        """主运行流程"""
        # 创建UDP套接字
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        # 1. 三次握手
        if not self.connect():
            log_event("错误", "连接失败，程序退出")
            return

        # 2. 发送所有数据
        self.send_all_data()

        # 3. 断开连接
        self.disconnect()

        # 4. 打印统计信息
        self.print_statistics()

        # 5. 关闭套接字
        self.sock.close()


def main():
    """
    程序入口
    用法: python udpclient.py <服务器IP> <端口>
    """
    global log_file

    # 检查命令行参数
    if len(sys.argv) < 3:
        print("=" * 60)
        print("UDP GBN客户端")
        print("=" * 60)
        print("用法: python udpclient.py <服务器IP> <端口>")
        print("示例: python udpclient.py 127.0.0.1 9999")
        print("      python udpclient.py 192.168.1.100 8888")
        sys.exit(1)

    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])

    # 打开日志文件（要求3.c: 自动生成run_log.txt）
    log_file = open('run_log.txt', 'w', encoding='utf-8')

    # 记录程序启动信息
    log_event("=" * 60, "程序启动")
    log_event("程序启动", "UDP GBN客户端")
    log_event("参数", f"服务器={server_ip}:{server_port}")
    log_event("学号", f"后4位={STUDENT_ID_LAST4}, StudentID=0x{STUDENT_ID_FIELD:04X}")
    log_event("配置", f"窗口={WINDOW_SIZE}字节, 每包{MIN_DATA_SIZE}~{MAX_DATA_SIZE}字节随机")
    log_event("配置", f"丢包率=20%(服务端模拟), GBN重传=整个窗口")

    # 创建客户端并运行
    client = GBNClient(server_ip, server_port)
    try:
        client.run()
    except Exception as e:
        log_event("错误", str(e))
    finally:
        log_event("=" * 60, "程序结束")
        log_file.close()


if __name__ == '__main__':
    main()