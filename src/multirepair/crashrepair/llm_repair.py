# -*- coding: utf-8 -*-
import difflib
import re

from json_repair import repair_json
import json
import os
# from pydantic import BaseModel
from loguru import logger
import openai
from openai import OpenAI
import tempfile
import subprocess
from ..core.config import LLMConfig
from ..core.functions import get_parser
from .extract_tokens import extract_tokens
from .extract_phrases import extract_all_phrases

# Legacy single-shot generator: credentials and endpoint come from ``.env``
# (OPENCODE_URL / OPENCODE_GO_API_KEY, optional MULTIREPAIR_MODEL).
_TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates"
)

_llm_config = LLMConfig.from_env()
openai.api_key = _llm_config.api_key
client = OpenAI(api_key=_llm_config.api_key, base_url=_llm_config.base_url)


# class PatchFunction(BaseModel):
# 	function: str


# def get_response(question):
# 	response = client.beta.chat.completions.parse(
# 		model="gpt-4o-mini",
# 		messages=[
# 			{ "role": "system", "content": "You are now playing the role of a vulnerability repair expert." },
# 			{ "role": "user", "content": question },
# 		],
# 		response_format=PatchFunction
# 	)
# 	text = response.choices[0].message.parsed
# 	return text.function
def get_response(question):
	response = client.chat.completions.create(
		# model="gpt-4o-2024-05-13",
		# model="gemini-1.5-flash-002",
		# model="anthropic/claude-3.5-sonnet",
		model=_llm_config.model,
		messages=[
			{ "role": "system", "content": "You are now playing the role of a vulnerability repair expert." },
			{ "role": "user", "content": question },
		],
		response_format={
			"type":        "json_schema",
			"json_schema": {
				"name":   "patch_function_generation",
				"schema": {
					"type":                 "object",
					"properties":           {
						"function":    { "type": "string" },
						"explanation": { "type": "string" }
					},
					"required":             ["function", "explanation"],
					"additionalProperties": False
				},
				"strict": True
			}
		}
	)
	text = response.choices[0].message.content
	try:
		text = repair_json(text)
		json_result = json.loads(text)
		if 'function' in json.loads(text):
			return json_result['function']
	except json.JSONDecodeError:
		logger.info("Failed to decode JSON")
	if 'function' not in json.loads(text):
		patch: str = ''
		if '```c' in text and '```' in text:
			patch = text[text.find('```c') + 4:text.find('```', 2)]
		else:
			patch = text
		if '\\ No newline at end of file' in patch:
			patch = patch.replace('\\ No newline at end of file', '')
		return patch


with open(os.path.join(_TEMPLATE_DIR, 'repair_function.txt'), 'r', encoding='utf-8') as f:
	repair_function = f.read()

# with open(os.path.join(_TEMPLATE_DIR, 'repair_block.txt'), 'r', encoding='utf-8') as f:
#     repair_block = f.read()

with open(os.path.join(_TEMPLATE_DIR, 'iterative_function.txt'), 'r', encoding='utf-8') as f:
	iterative_function = f.read()


def print_diff(func, func_before):
	"""Print the unified diff between two code strings"""
	diff = difflib.unified_diff(
		func_before.split('\n'),
		func.split('\n'),
		n=1000000,  # Set to a very large number to show all context
	)
	return diff


def get_information_from_example(func_before, func):
	diff = print_diff(func, func_before)
	n = 0
	line_number_sequence = []
	vulnerable_hunk = []
	for line in diff:
		print(line)
		if line.startswith('+'):
			line_number_sequence.append('[ADD]')
		elif line.startswith('-'):
			line_number_sequence.append('[' + str(n) + ']')
			vulnerable_hunk.append(line)
		elif line.startswith('?'):
			pass
		else:
			line_number_sequence.append(str(n))
		n += 1
	return line_number_sequence, vulnerable_hunk


def get_function_from_file(file_path, line_number):
	parser = get_parser()
	
	with open(file_path, 'r', encoding='utf-8') as f_get_file:
		code = f_get_file.read()
	
	tree = parser.parse(bytes(code, 'utf-8'))
	root_node = tree.root_node
	
	def get_function_node(node, line_number):
		if node.type == 'function_definition':
			start_line = node.start_point[0]
			end_line = node.end_point[0]
			if start_line <= line_number <= end_line:
				return start_line, end_line
		for child in node.children:
			result = get_function_node(child, line_number)
			if result:
				return result
		return None
	
	results = get_function_node(root_node, line_number)
	if results:
		start_line = results[0]
		end_line = results[1]
		indent = ' ' * (len(code.split('\n')[start_line]) - len(code.split('\n')[start_line].lstrip()))
		
		function_code = '\n'.join(code.split('\n')[start_line:end_line + 1])
		# 去除function_code中每一行的第一个indent
		for i in range(len(function_code.split('\n'))):
			if function_code.split('\n')[i].startswith(indent):
				function_code.split('\n')[i] = function_code.split('\n')[i][len(indent):]
		return start_line, end_line, function_code, code.split('\n')[line_number - 1][len(indent):], indent
	else:
		return None


def generate_candidates(patch, source_file_path, start_line, end_line, first_indent):
	with open(source_file_path, 'r', encoding='utf-8') as f:
		code = f.read()
		original_lines = code.split('\n')
		patch_lines = original_lines[0:start_line] + [first_indent + line for line in
													  patch.split('\n')] + original_lines[end_line + 1:]
		_, patch_filename = tempfile.mkstemp(suffix=".c")
		# 将补丁内容写入刚刚创建的临时文件中。
		with open(patch_filename, "w", encoding='utf-8') as fh:
			fh.write('\n'.join(patch_lines))
		
		if os.path.exists("/tmp/diff.patch"):
			os.remove("/tmp/diff.patch")
		command = f"diff -Naur {source_file_path} {patch_filename} > /tmp/diff.patch"
		# try:
		subprocess.call(
			command,
			shell=True,
		)
		# finally:
		#     os.remove(patch_filename)
		with open("/tmp/diff.patch", 'r', encoding='utf-8') as f:
			diff_str = f.read()
			# 删除diff中以'---'或'+++'开头的行
			diff_str = '\n'.join(
				[line for line in diff_str.split('\n') if
				 not (line.startswith('---') or line.startswith('+++'))],
			)
	return diff_str


def generate_three_grained_results(vulnerable_line):
	"""
	将vulnerable_line按照三种粒度进行拆分.
	首先是语句粒度，直接返回vulnerable_line;
	其次是短语粒度，按照表达式进行拆分；
	最后是token粒度，按照token进行拆分。

	Parameters
	----------
	vulnerable_line

	Returns
	-------
	list(statement-level-result, phrase-level-result, token-level-result)
	"""
	statement_level_result = [vulnerable_line]
	phrase_level_result = extract_all_phrases(vulnerable_line)
	token_level_result = extract_tokens(vulnerable_line)
	return [statement_level_result, phrase_level_result, token_level_result]


def generate_use_llms_from_localization_list(
		localization_list,
		vulnerability_type,
		output_path,
		vulnerability_related_functions
):
	"""
	Generate candidates from a localization list using LLMs in an iterative process.
	Parameters
	----------
	localization_list: 代表漏洞定位信息的列表
	vulnerability_type：漏洞类型
	output_path：生成补丁的文件位置
	vulnerability_related_functions：漏洞相关函数的列表，列表中每个元素代表一个函数

	Returns
	-------

	"""
	logger.info(f"Generating candidates from localization dict in iterative process")
	total_candidates = []
	patch_id = 0
	for i in localization_list:
		vulnerable_file_path = i['location'].split(':')[0]
		line_number = int(i['location'].split(':')[1])
		crash_free_constrain = i['constraint'] if 'constraint' in i else ''
		# token_number = int(i['location'].split(':')[2])
		results = get_function_from_file(vulnerable_file_path, line_number)
		if results:
			start_line = results[0]
			end_line = results[1]
			function = results[2]
			vulnerable_line = results[3]  # 代表漏洞代码语句，非行号
			indent = results[4]
			
			prompt = iterative_function.format(
				vulnerable_function=function,
				line=vulnerable_line,
				crash_free_constrain=crash_free_constrain,
				vulnerability_related_functions=vulnerability_related_functions,
				number=line_number - start_line + 1,
			)
			for _ in range(3):
				try:
					patch = get_response(prompt)
				except Exception as e:
					logger.error(f"Error generating patch: {e}, retrying...")
					logger.error(f"报错prompt:{prompt}")
					# 重新生成三次补丁，如果某一次不报错，就结束，如果所有都报错，就跳过这个漏洞
					retry_number = 3
					while retry_number > 0:
						try:
							patch = get_response(prompt)
							break
						except Exception as e:
							logger.error(f"Error generating patch: {e}, retrying...")
							retry_number -= 1
					if retry_number == 0:
						logger.error(f"Failed to generate patch after 3 retries, skipping this vulnerability.")
					# 跳过这个漏洞
					continue
				
				diff = generate_candidates(
					patch,
					vulnerable_file_path,
					start_line,
					end_line,
					indent,
				)
				total_candidates.append(
					{
						'diff':     diff,
						'id':       patch_id,
						'location': i['location'],
					},
				)
				patch_id += 1
	logger.info(f"total_candidates:#{total_candidates}")
	with open(output_path, 'w', encoding='utf-8') as f_1:
		f_1.write(json.dumps(total_candidates, ensure_ascii=False, indent=4))


def clean_ansi_codes(text):
	"""清除 ANSI 转义序列"""
	ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
	return ansi_escape.sub('', text)


def generate_use_llms_for_crash_location(
		project: str,
		vul_id: str,
		vulnerability_type,
		crash_location: str,
		output_path: str,
		related_function_list: list,
		Component1: str,
		Component2: str,
):
	"""
		Generate candidates from a localization file using LLMs.
		Parameters
		----------
		localization_path: 代表漏洞定位信息的文件路径
		output_path：生成补丁的文件位置
		related_function_list：漏洞相关函数的列表，列表中每个元素代表一个函数

		Returns
		-------

		"""
	global vulnerable_file_path, line_number, crash_free_constrain, last_crash_location
	total_candidates = []
	patch_id = 0
	with open(f'/logs/{project}/{vul_id}/orchestrator.log', 'r', encoding='utf-8') as f:
		log = f.read()
	
	# 定义正则表达式
	crash_location_pattern = r'\[info\] crash location: (.+)'
	constraint_pattern = r'\[info\] crash free constraint: (.+)'
	# 查找所有匹配项
	crash_location_matches = re.findall(crash_location_pattern, log)
	constraint_matches = re.findall(constraint_pattern, log)
	# 获取最后一个匹配项
	if crash_location_matches:
		last_crash_location = crash_location_matches[-1]
		last_crash_location = clean_ansi_codes(last_crash_location)
		print(last_crash_location)
		vulnerable_file_path = last_crash_location.split(':')[0]
		line_number = int(last_crash_location.split(':')[1])
		print(vulnerable_file_path)
		print(line_number)
	else:
		print("No crash location found.")
	
	if constraint_matches:
		crash_free_constrain = constraint_matches[-1]
		crash_free_constrain = clean_ansi_codes(crash_free_constrain)
		print(crash_free_constrain)
	results = get_function_from_file(vulnerable_file_path, line_number)
	if results:
		start_line = results[0]
		end_line = results[1]
		function = results[2]
		vulnerable_line = results[3]  # 代表漏洞代码语句，非行号
		indent = results[4]
		three_grained_results = []
		logger.info(f"Component1: {Component1}, Component2: {Component2}")
		if Component1 == 'Overall':
			three_grained_results = generate_three_grained_results(vulnerable_line)
			logger.info(f"three_grained_results: {three_grained_results}")
		else:
			three_grained_results = [[vulnerable_line]]
		if Component2 == 'Overall':
			related_function_list = related_function_list
			logger.info(f"related_function_list: {related_function_list}")
		else:
			related_function_list = []
		for grained in three_grained_results:
			for rootcause in grained:
				prompt = repair_function.format(
					project=project,
					function=function,
					rootcause=rootcause,
					vulnerability_type=vulnerability_type,
					crash_free_constrain=crash_free_constrain,
					line=vulnerable_line,
					vulnerability_related_functions=str(related_function_list),
					number=line_number - start_line + 1,
				)
				for _ in range(5):
					patch = get_response(prompt)
					diff = generate_candidates(
						patch,
						vulnerable_file_path,
						start_line,
						end_line,
						indent,
					)
					total_candidates.append(
						{
							'diff':     diff,
							'id':       patch_id,
							'location': last_crash_location,
						},
					)
					patch_id += 1
	print("total_candidates:{}".format(total_candidates))
	with open(output_path, 'w', encoding='utf-8') as f:
		f.write(json.dumps(total_candidates, ensure_ascii=False, indent=4))


def generate_use_llms_from_localization_path(
		localization_path: str,
		output_path: str,
		vulnerability_type: str,
		related_function_list: list,
		Component1: str,
		Component2: str,
):
	"""
	Generate candidates from a localization file using LLMs.
	Parameters
	----------
	localization_path: 代表漏洞定位信息的文件路径
	output_path：生成补丁的文件位置
	related_function_list：漏洞相关函数的列表，列表中每个元素代表一个函数

	Returns
	-------

	"""
	total_candidates = []
	patch_id = 0
	with open(localization_path, "r", encoding='utf-8') as fh:
		localization = json.loads(fh.read())
	for i in localization:
		vulnerable_file_path = i['location'].split(':')[0]
		line_number = int(i['location'].split(':')[1])
		crash_free_constrain = i['constraint'] if 'constraint' in i else ''
		# token_number = int(i['location'].split(':')[2])
		results = get_function_from_file(vulnerable_file_path, line_number)
		if results:
			start_line = results[0]
			end_line = results[1]
			function = results[2]
			vulnerable_line = results[3]  # 代表漏洞代码语句，非行号
			indent = results[4]
			three_grained_results = []
			logger.info(f"Component1: {Component1}, Component2: {Component2}")
			if Component1 == 'Overall':
				three_grained_results = generate_three_grained_results(vulnerable_line)
			else:
				three_grained_results = [[vulnerable_line]]
			if Component2 == 'Overall':
				related_function_list = related_function_list
			else:
				related_function_list = []
			for grained in three_grained_results:
				for rootcause in grained:
					prompt = repair_function.format(
						function=function,
						rootcause=rootcause,
						vulnerability_type=vulnerability_type,
						crash_free_constrain=crash_free_constrain,
						line=vulnerable_line,
						vulnerability_related_functions=str(related_function_list),
						number=line_number - start_line + 1,
					)
					for _ in range(1):
						patch = get_response(prompt)
						diff = generate_candidates(
							patch,
							vulnerable_file_path,
							start_line,
							end_line,
							indent,
						)
						total_candidates.append(
							{
								'diff':     diff,
								'id':       patch_id,
								'location': i['location'],
							},
						)
						patch_id += 1
	print("total_candidates:{}".format(total_candidates))
	with open(output_path, 'w', encoding='utf-8') as f:
		f.write(json.dumps(total_candidates, ensure_ascii=False, indent=4))

# if __name__ == '__main__':
#     file_path = './localization.json'
#     generate_use_llms(file_path, "./candidate.json")
