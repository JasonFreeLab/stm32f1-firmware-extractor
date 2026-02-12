#!/usr/bin/env python3

import socket
import time

# OpenOCD Tcl接口配置
HOST = 'localhost'
PORT = 6666
COMMAND_TOKEN = b'\x1a'

def send_command(cmd):
    """发送命令到OpenOCD并获取响应"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    
    # 发送命令
    data = cmd.encode('utf-8') + COMMAND_TOKEN
    sock.send(data)
    
    # 接收响应
    response = b''
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
        if COMMAND_TOKEN in chunk:
            break
    
    sock.close()
    return response.decode('utf-8').strip()[:-1]

def search_for_reset_handler():
    """搜索可能的复位处理函数"""
    print("搜索可能的复位处理函数...")
    
    # 从向量表开始，搜索有效的代码区域
    search_range = [(0x08004000, 0x08008000), (0x08008000, 0x08010000)]
    
    for start_addr, end_addr in search_range:
        print(f"\n搜索范围 0x{start_addr:08X} - 0x{end_addr:08X}:")
        
        # 以16字节为步长搜索
        for addr in range(start_addr, end_addr, 16):
            try:
                result = send_command(f'read_memory {addr} 32 4')
                values = result.split()
                
                # 检查是否有看起来像代码的模式
                if len(values) == 4:
                    # 检查是否有典型的ARM Cortex-M3启动代码模式
                    # 比如设置栈指针、初始化内存等
                    if any('0x2000' in v for v in values):  # 可能的栈指针设置
                        print(f"  0x{addr:08X}: 可能的栈设置 - {result}")
                    
                    # 检查是否有跳转到main的指令
                    if any('0x800' in v and '0x801' not in v for v in values):
                        print(f"  0x{addr:08X}: 可能的跳转指令 - {result}")
                        
            except Exception as e:
                pass

def main():
    print("=== STM32F1 APP分析 ===")
    print("芯片: STM32F103C8T6 (64KB Flash)")
    print("时间:", time.strftime("%Y-%m-%d %H:%M:%S"))
    print()
    
    try:
        # 1. 重置并停止设备
        print("1. 重置并停止设备...")
        result = send_command('reset halt')
        print(result)
        print()
        
        # 2. 分析向量表
        print("2. 分析向量表...")
        result = send_command('read_memory 0x08004000 32 16')
        print(result)
        print()
        
        # 3. 分析实际代码结构
        print("3. 分析实际代码结构...")
        
        # 读取0x08004008（NMI处理函数）地址的内容
        print("NMI处理函数内容:")
        result = send_command('read_memory 0x08005b1f 32 16')
        print(result)
        print()
        
        # 读取0x08005c85（PendSV处理函数）地址的内容
        print("PendSV处理函数内容:")
        result = send_command('read_memory 0x08005c85 32 16')
        print(result)
        print()
        
        # 4. 搜索可能的复位处理函数
        search_for_reset_handler()
        print()
        
        # 5. 尝试从NMI处理函数启动
        print("5. 尝试从NMI处理函数启动...")
        print("设置VTOR:", send_command('write_memory 0xe000ed08 32 0x08004000'))
        print("设置栈指针:", send_command('reg sp 0x20001fc0'))
        print("设置PC到NMI处理函数:", send_command('reg pc 0x08005b1f'))
        print("运行:", send_command('resume'))
        time.sleep(2)
        print("停止:", send_command('halt'))
        print("最终状态:", send_command('get_reg {pc sp xpsr}'))
        print()
        
        print("=== APP分析完成！ ===")
        print("\n结论:")
        print("- 芯片: STM32F103C8T6 (64KB Flash)")
        print("- 实际有效代码到0x08010000左右")
        print("- 向量表中的APP入口点0x0801401d超出了实际Flash大小")
        print("- 建议从NMI处理函数或其他有效地址启动")
        
    except Exception as e:
        print(f"错误: {e}")
        import traceback
        traceback.print_exc()

if __name__ == '__main__':
    main()
