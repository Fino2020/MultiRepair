#!/usr/bin/python3
# _*_ coding: utf-8 _*_
#
# Copyright (C) 2025 - 2025 Fino, Inc. All Rights Reserved 
#
# @Time    : 2025/9/16 21:38
# @Author  : Fino
# @File    : showdiff.py
# @IDE     : PyCharm

function_1 = '''
def bubble_sort(arr):
    """
    冒泡排序算法实现
    
    Args:
        arr (list): 待排序的列表
    
    Returns:
        list: 排序后的列表
    """
    n = len(arr)
    # 外层循环控制排序轮数
    for i in range(n):
        # 设置标志位，优化算法性能
        swapped = False
        # 内层循环进行相邻元素比较和交换
        for j in range(0, n - i - 1):
            # 如果前一个元素大于后一个元素，则交换位置
            if arr[j] > arr[j + 1]:
                arr[j], arr[j + 1] = arr[j + 1], arr[j]
                swapped = True
        # 如果这一轮没有发生交换，说明数组已经有序，可以提前结束
        if not swapped:
            break
    return arr
'''

function_2 = '''
def bubble_sort(arr):
    """
    冒泡排序算法实现

    Args:
        arr (list): 待排序的列表

    Returns:
        list: 排序后的列表
    """
    n = len(arr)
    # 外层循环控制排序轮数
    for i in range(n):
        # 设置标志位，优化算法性能
        swapped = True
        if swapped:
            print('aaaaa')
        # 内层循环进行相邻元素比较和交换
        for j in range(0, n - i - 1):
            # 如果前一个元素大于后一个元素，则交换位置
            if arr[j] > arr[j + 1]:
                arr[j], arr[j + 1] = arr[j + 1], arr[j]
                swapped = True
        # 如果这一轮没有发生交换，说明数组已经有序，可以提前结束
        if not swapped:
            break
    return arr
'''
import difflib

# 输出差异
for line in difflib.ndiff(function_1.splitlines(), function_2.splitlines()):
	print(line)
