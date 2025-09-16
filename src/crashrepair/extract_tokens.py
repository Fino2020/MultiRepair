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


def extract_tokens(line):
	code = remove_c_comments(line)
	# 只匹配标识符和数字
	pattern = re.compile(r'\b[_a-zA-Z][_a-zA-Z0-9]*\b|\d+')
	tokens = pattern.findall(code)
	return list(set(tokens))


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
			results = extract_tokens(line)
			print(results)
