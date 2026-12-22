import re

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
