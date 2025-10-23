#!/usr/bin/python3
# _*_ coding: utf-8 _*_
#
# Copyright (C) 2025 - 2025 Fino, Inc. All Rights Reserved 
#
# @Time    : 2025/10/15 10:21
# @Author  : Fino
# @File    : traverse.py
# @IDE     : PyCharm
from tree_sitter import Language, Parser

Language.build_library(
	
	# Store the library in the `build` directory
	'../tree-sitter/build/my-languages.so',
	
	# Include one or more languages
	[
		'../tree-sitter/vendor/tree-sitter-c',
	],
)

C_LANGUAGE = Language('../tree-sitter/build/my-languages.so', 'c')
parser = Parser()
parser.set_language(C_LANGUAGE)
code = '''
for (ci = 0; ci < nc; ci++) {
'''


# 在现有代码之后添加以下内容
def traverse_tree(node, source_code, level=0):
	"""
	递归遍历 AST 节点并打印节点信息

	Args:
		node: 当前遍历到的节点
		source_code: 原始源代码字符串，用于提取节点对应的文本
		level: 当前节点所在的层级
	"""
	# 打印当前节点的类型和对应源码片段
	print("  " * level + f"{node.type}: {source_code[node.start_byte:node.end_byte]}")
	
	# 遍历子节点
	for child in node.children:
		traverse_tree(child, source_code, level + 1)


# 解析代码生成语法树
tree = parser.parse(bytes(code, "utf8"))

# 开始遍历语法树根节点
traverse_tree(tree.root_node, code)
