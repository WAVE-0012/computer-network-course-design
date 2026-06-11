========================================
TCP Socket Programming - Task1
学号：241002302
姓名：张颢议
========================================

【运行环境】
- 操作系统：Windows 11
- Python版本：3.10+
- 依赖库：无（仅使用标准库）

【文件说明】
- reversetcpserver.py : 服务器端程序
- reversetcpclient.py : 客户端程序
- input.txt           : 测试文件
- run_log.txt         : 运行日志（自动生成）
- reversed_output.txt : 反转结果（自动生成）

【启动步骤】

1. 打开第一个终端，启动服务器：
   cd task1
   python reversetcpserver.py 8888

2. 打开第二个终端，运行客户端：
   cd task1
   python reversetcpclient.py 127.0.0.1 8888 input.txt 50 100 42

【命令行参数说明】

服务器：
  python reversetcpserver.py [端口号]
  示例：python reversetcpserver.py 8888

客户端：
  python reversetcpclient.py <服务器IP> <端口> <文件路径> <Lmin> <Lmax> [随机种子]
  示例：python reversetcpclient.py 127.0.0.1 8888 input.txt 50 100 42

【参数含义】
- 服务器IP：服务器的IP地址（本地测试用127.0.0.1）
- 端口：服务器监听的端口号
- 文件路径：要反转的文本文件
- Lmin：分块最小长度（字节）
- Lmax：分块最大长度（字节）
- 随机种子：可选，用于固定随机分块结果

【输出说明】
- 终端显示：每个块的反转文本
- reversed_output.txt：完整反转后的文件
- run_log.txt：详细日志（含时间戳）

【注意事项】
1. 先启动服务器，再运行客户端
2. 确保端口8888没有被占用
3. 按Ctrl+C可停止服务器

========================================