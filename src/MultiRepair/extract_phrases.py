import re

# Use the grammar shipped by the ``tree_sitter_c`` wheel when available; the
# legacy ``Language.build_library`` API was removed in tree-sitter 0.22+.
try:
	import tree_sitter
	import tree_sitter_c
	_LANGUAGE = tree_sitter.Language(tree_sitter_c.language())
	parser = tree_sitter.Parser(_LANGUAGE)
except Exception:  # pragma: no cover - keep importable without the grammar
	_LANGUAGE = None
	parser = None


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


def extract_all_phrases(line):
	tree = parser.parse(bytes(line, "utf8"))
	root = tree.root_node
	results = []
	for n in root.children:
		results += extract_phrases(line, n)
	return results
