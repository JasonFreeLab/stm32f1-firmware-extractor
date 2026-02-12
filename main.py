##
## Copyright (C) 2019 Marc Schink <dev@zapb.de>
##
## This program is free software: you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation, either version 3 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program.  If not, see <http://www.gnu.org/licenses/>.
##

import sys
import math
import argparse
import struct
import socket
import logging
import time


# 配置日志
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('fw_flash.log'),
        logging.StreamHandler()
    ]
)

class Register:
    R0 = 'r0'
    R1 = 'r1'
    R2 = 'r2'
    R3 = 'r3'
    R4 = 'r4'
    R5 = 'r5'
    R6 = 'r6'
    R7 = 'r7'
    R8 = 'r8'
    R9 = 'r9'
    R10 = 'r10'
    R11 = 'r11'
    R12 = 'r12'
    SP = 'sp'
    LR = 'lr'
    PC = 'pc'
    PSR = 'xpsr'

WORD_SIZE = 4
INITIAL_SP = 0x20000200
VTOR_ADDR = 0xe000ed08
ICSR_ADDR = 0xe000ed04
SHCSR_ADDR = 0xe000ed24
NVIC_ISER0_ADDR = 0xe000e100
NVIC_ISPR0_ADDR = 0xe000e200
DEMCR_ADDR = 0xe000edfc
MEM_XN_ADDR = 0xe0000000

SVC_INST_ADDR = 0x20000000
NOP_INST_ADDR = 0x20000002
LDR_INST_ADDR = 0x20000004
UNDEF_INST_ADDR = 0x20000006

INACCESSIBLE_EXC_NUMBERS = [0, 1, 7, 8, 9, 10, 13]

class OpenOcd:
    COMMAND_TOKEN = '\x1a'

    def __init__(self, host='localhost', port=6666):
        self._tcl_rpc_host = host
        self._tcl_rpc_port = port
        self._buffer_size = 4096
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def connect(self):
        self._socket.connect((self._tcl_rpc_host, self._tcl_rpc_port))

    def close(self):
        self._socket.close()

    def send(self, cmd):
        data = (cmd + OpenOcd.COMMAND_TOKEN).encode('utf-8')
        self._socket.send(data)
        return self._recv()

    def _recv(self):
        data = bytes()
        while True:
            tmp = self._socket.recv(self._buffer_size)
            data += tmp
            if bytes(OpenOcd.COMMAND_TOKEN, encoding='utf-8') in tmp:
                break
        data = data.decode('utf-8').strip()
        return data[:-1]

    def exit(self):
        self.send('exit')

    def step(self):
        self.send('step')

    def halt(self):
        self.send('halt')

    def write_memory(self, address, data, word_length=32):
        values = ' '.join(['0x%x' % v for v in data])
        self.send('write_memory 0x%x %d {%s}' % (address, word_length, values))

    def read_register(self, register):
        try:
            raw = self.send('reg %s' % register)
            lines = raw.strip().split('\n')
            for line in lines:
                line = line.strip()
                if line and not line.startswith('>') and not line.startswith('reg'):
                    parts = line.split(': ')
                    if len(parts) >= 2:
                        return int(parts[1], 16)
            return None
        except:
            return None

    def write_register(self, register, value):
        self.send('reg %s 0x%x' % (register, value))

    def write_registers(self, registers):
        reg_values = []
        for reg, value in registers.items():
            reg_values.append(reg)
            reg_values.append('0x%x' % value)
        if reg_values:
            reg_values_str = ' '.join(reg_values)
            self.send('set_reg {%s}' % reg_values_str)

    def read_register_list(self, registers):
        register_names_str = ' '.join([str(reg) for reg in registers])
        raw = self.send('get_reg {%s}' % register_names_str)
        lines = raw.strip().split('\n')
        register_lines = []
        for line in lines:
            line = line.strip()
            if line and not line.startswith('>') and not line.startswith('get_reg'):
                register_lines.append(line)
        parts = ' '.join(register_lines).split()
        if len(parts) % 2 != 0:
            return (None, None)
        result = {}
        for i in range(0, len(parts), 2):
            reg_name = parts[i]
            reg_value = int(parts[i+1], 0)
            result[reg_name] = reg_value
        pc = result.get('pc')
        xpsr = result.get('xpsr')
        return (pc, xpsr)

def generate_exception(openocd, vt_address, exception_number):
    logging.debug('生成异常: 向量表地址=0x%x, 异常编号=%d', vt_address, exception_number)
    openocd.send('reset halt')
    openocd.write_memory(VTOR_ADDR, [vt_address])

    registers = dict()

    if exception_number == 2:
        openocd.write_memory(ICSR_ADDR, [1 << 31])
        registers[Register.PC] = NOP_INST_ADDR
    elif exception_number == 3:
        registers[Register.PC] = UNDEF_INST_ADDR
    elif exception_number == 4:
        registers[Register.PC] = MEM_XN_ADDR
        openocd.write_memory(SHCSR_ADDR, [0x10000])
    elif exception_number == 5:
        registers[Register.PC] = LDR_INST_ADDR
        openocd.write_memory(SHCSR_ADDR, [0x20000])
        registers[Register.R6] = 0xffffff00
    elif exception_number == 6:
        registers[Register.PC] = UNDEF_INST_ADDR
        openocd.write_memory(SHCSR_ADDR, [0x40000])
    elif exception_number == 11:
        registers[Register.PC] = SVC_INST_ADDR
    elif exception_number == 12:
        registers[Register.PC] = NOP_INST_ADDR
        openocd.write_memory(DEMCR_ADDR, [1 << 17])
    elif exception_number == 14:
        openocd.write_memory(ICSR_ADDR, [1 << 28])
        registers[Register.PC] = NOP_INST_ADDR
    elif exception_number == 15:
        openocd.write_memory(ICSR_ADDR, [1 << 26])
        registers[Register.PC] = NOP_INST_ADDR
    elif exception_number >= 16:
        ext_interrupt_number = exception_number - 16
        register_offset = (ext_interrupt_number // 32) * WORD_SIZE
        value = (1 << (ext_interrupt_number % 32))
        openocd.write_memory(NVIC_ISER0_ADDR + register_offset, [value])
        openocd.write_memory(NVIC_ISPR0_ADDR + register_offset, [value])
        registers[Register.PC] = NOP_INST_ADDR
    else:
        sys.exit('Exception number %u not handled' % exception_number)

    registers[Register.PSR] = 0x01000000
    registers[Register.SP] = INITIAL_SP

    for reg in registers:
        openocd.write_register(reg, registers[reg])

    openocd.send('step')
    logging.debug('异常生成完成: %d', exception_number)

def recover_pc(openocd):
    logging.debug('正在恢复PC值')
    (pc, xpsr) = openocd.read_register_list([Register.PC, Register.PSR])
    logging.debug('pc (/32): 0x%x', pc)
    logging.debug('xpsr (/32): 0x%x', xpsr)

    t_bit = (xpsr >> 24) & 0x1
    result = pc | t_bit
    logging.debug('成功恢复PC值: 0x%x', result)
    return result

def align(address, base):
    return address - (address % base)

def determine_num_ext_interrupts(openocd):
    count = 0

    for i in range(0, 496):
        openocd.send('reset init')

        register_offset = (i // 32) * WORD_SIZE
        value = (1 << (i % 32))

        # 使能中断
        openocd.write_memory(NVIC_ISER0_ADDR + register_offset, [value])
        # 触发中断
        openocd.write_memory(NVIC_ISPR0_ADDR + register_offset, [value])

        # 恢复PC值
        openocd.write_register(Register.PC, NOP_INST_ADDR)
        # 恢复PSR值
        openocd.write_register(Register.PSR, 0x01000000)
        # 恢复SP值
        openocd.write_register(Register.SP, INITIAL_SP)

        # 执行一步
        openocd.step()
        # 读取PSR值
        xpsr = openocd.read_register(Register.PSR)
        exception_number = xpsr & 0x1ff

        # 检查异常编号是否匹配
        if exception_number != (i + 16):
            break

        count += 1
        if count % 10 == 0:
            logging.debug('已检测到 %d 个外部中断', count)

    return count

def calculate_vtor_exc(address, num_exceptions):
    table_size = 2 ** int(math.log(num_exceptions, 2))
    vtor_address = align(address, table_size * WORD_SIZE)

    exception_number = (address - vtor_address) // WORD_SIZE

    if exception_number not in INACCESSIBLE_EXC_NUMBERS:
        return (vtor_address, exception_number)

    if (vtor_address % (table_size * 2 * WORD_SIZE)) != 0 \
            and (exception_number + table_size) < num_exceptions:
        exception_number += table_size

    return (vtor_address, exception_number)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('address', help='Extraction start address')
    parser.add_argument('length', help='Number of words to extract')
    parser.add_argument('--value', default='0xffffffff',
        help=('Value to be used for non-extractable memory words. '  
              'Use "skip" to ignore them'))
    parser.add_argument('--binary', action='store_true',
        help='Output binary')
    parser.add_argument('--host', default='localhost',
        help='OpenOCD Tcl interface host')
    parser.add_argument('--port', type=int, default=6666,
        help='OpenOCD Tcl interface port')
    args = parser.parse_args()

    start_address = int(args.address, 0)
    length = int(args.length, 0)
    skip_value = args.value
    binary_output = args.binary

    if skip_value != 'skip':
        skip_value = int(skip_value, 0)

    oocd = OpenOcd(args.host, args.port)

    logging.info('正在连接到OpenOCD服务器: %s:%d', args.host, args.port)
    try:
        oocd.connect()
        logging.info('成功连接到OpenOCD服务器')
    except Exception as e:
        logging.error('连接OpenOCD服务器失败: %s', str(e))
        sys.exit('Failed to connect to OpenOCD')

    oocd.halt()
    # 禁用所有中断
    oocd.send('cortex_m maskisr off')

    # 写入SVC指令，用于触发异常
    oocd.write_memory(SVC_INST_ADDR, [0xdf00], word_length=16)
    # 写入NOP指令，用于占位
    oocd.write_memory(NOP_INST_ADDR, [0xbf00], word_length=16)
    # 写入LDR指令，用于加载异常向量表地址
    oocd.write_memory(LDR_INST_ADDR, [0x7b75], word_length=16)
    # 写入UNDEF指令，用于触发未定义异常
    oocd.write_memory(UNDEF_INST_ADDR, [0xffff], word_length=16)

    # 确定外部中断数量
    num_exceptions = 16 + determine_num_ext_interrupts(oocd)
    logging.info('确定外部中断数量: %d', num_exceptions - 16)
    end_address = start_address + (length * WORD_SIZE)
    logging.info('开始提取固件: 起始地址=0x%x, 长度=%d字', start_address, length)

    for address in range(start_address, end_address, WORD_SIZE):
        (vtor_address, exception_number) = calculate_vtor_exc(address, num_exceptions)
        logging.debug('异常编号: %d 地址: 0x%x VTOR: 0x%x', exception_number, address, vtor_address)
        if address == 0x08000000:
            oocd.send('reset halt')
            recovered_value = oocd.read_register(Register.SP)
        elif address == 0x08000004:
            oocd.send('reset halt')
            recovered_value = recover_pc(oocd)
        elif exception_number in INACCESSIBLE_EXC_NUMBERS:
            logging.debug('处理不可访问的异常编号: %d 地址: 0x%x', exception_number, address)
            recovered_value = None
        else:
            generate_exception(oocd, vtor_address, exception_number)
            recovered_value = recover_pc(oocd)

        if recovered_value is None and skip_value == 'skip':
            continue

        if recovered_value is None:
            recovered_value = skip_value

        if binary_output:
            output_value = struct.pack('<I', recovered_value)
            sys.stdout.buffer.write(output_value)
        else:
            output_value = '%08x: %08x\n' % (address, recovered_value)
            sys.stdout.write(output_value)

        sys.stdout.flush()

    oocd.exit()
    oocd.close()
