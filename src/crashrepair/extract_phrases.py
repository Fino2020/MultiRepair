from tree_sitter import Language, Parser
import difflib
import json
import re

# 编译 C 语言语法库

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


# code = '''
# if ((mnt_str != NULL && !memcmp(mnt_str, (*vfsp)->str, mnt_len + 1)) || (*vfsp)->obj == mnt_in) {
# }
# '''
#
# tree = parser.parse(bytes(code, "utf8"))
# root = tree.root_node

def remove_c_comments(code):
	# 去除多行注释和单行注释
	pattern = re.compile(
		r'//.*?$|/\*.*?\*/',
		re.DOTALL | re.MULTILINE
	)
	return re.sub(pattern, '', code)


def extract_phrases(code, node):
	code = remove_c_comments(code)
	# 处理 for 循环
	if node.type == 'for_statement':
		result = []
		for field in ['initializer', 'condition', 'update']:
			part = node.child_by_field_name(field)
			if part:
				result += extract_phrases(code, part)
		return result
	# 处理 if/else if
	if node.type == 'if_statement':
		cond = node.child_by_field_name('condition')
		result = []
		if cond:
			result += extract_phrases(code, cond)
		# 递归处理 else if
		else_node = node.child_by_field_name('alternative')
		if else_node and else_node.type == 'if_statement':
			result += extract_phrases(code, else_node)
		return result
	# 处理逗号表达式
	if node.type == 'comma_expression':
		result = []
		for child in node.children:
			if child.type != ',':
				result += extract_phrases(code, child)
		return result
	# 处理赋值
	if node.type == 'assignment_expression':
		return [code[node.start_byte:node.end_byte].strip()]
	# 处理函数调用
	if node.type == 'call_expression':
		return [code[node.start_byte:node.end_byte].strip()]
	# 处理二元表达式
	if node.type == 'binary_expression':
		op = node.children[1]
		op_text = op.text if hasattr(op, 'text') else None
		if op_text in [b'&&', b'||']:
			left = node.children[0]
			right = node.children[2]
			return extract_phrases(code, left) + extract_phrases(code, right)
	# 处理括号
	if node.type == 'parenthesized_expression':
		return extract_phrases(code, node.children[1])
	# 其他情况
	return [code[node.start_byte:node.end_byte].strip()]


def print_diff(func, func_before):
	"""Print the unified diff between two code strings"""
	diff = difflib.unified_diff(
		func_before.split('\n'),
		func.split('\n'),
	)
	return list(diff)


def get_information_from_example(func_before, func):
	diff = print_diff(func, func_before)
	print(diff)
	
	for line in diff[4:]:
		print(line)
		if line.startswith('-'):
			return line[1:].strip()  # 返回删除的行内容
	return None


def extract_all_phrases(line):
	tree = parser.parse(bytes(line, "utf8"))
	root = tree.root_node
	results = []
	for n in root.children:
		results += extract_phrases(line, n)
	return results


if __name__ == '__main__':
	# 找到 if 语句
	with open('extend/groundtruth.json', 'r', encoding='utf8') as f:
		loads = json.loads(f.read())
		for vul in loads:
			print('**********************************************')
			line = get_information_from_example(vul['func_before'], vul['func'])
			if line is None:
				continue
			print("line:{}".format(line))
			results = extract_all_phrases(line)
			print(results)
