import os.path
from src.crashrepair.LLMRepair import get_function_from_file, get_response


def extract_all_functions(path):
	functions = set()
	with open(path, 'r', encoding='utf-8') as f:
		readlines = f.readlines()
		for line in readlines:
			if line.replace('\n', '').strip() == '':
				continue
			else:
				# KLEE: TaintTrack: /klee-uclibc/libc/misc/internals/__uClibc_main.c:278:0:0 : argument : (_ bv579803784 64),从中提取/klee-uclibc/libc/misc/internals/__uClibc_main.c:278这部分
				if line.startswith("KLEE: TaintTrack: ") and '/data/vulnloc' in line:
					line = line.replace("KLEE: TaintTrack: ", "")
					parts = line.split(":")
					if len(parts) >= 3:
						file_path = parts[0].strip()
						line_number = parts[1].strip()
						print(f"File: {file_path}, Line: {line_number}")
						extracted_function = get_function_from_file(file_path, line_number)
						if extracted_function:
							functions.add(extracted_function)
					
					else:
						print("Line format is incorrect:", line)
				else:
					print("Line does not start with 'KLEE: TaintTrack:'", line)
	return functions


def extract_taint_function(analysis_directory):
	"""
	Extracts the taint function from a given analysis directory.

	Args:
		analysis_directory: The directory where the taint log exists.

	Returns:
		function: The extracted taint function.
	"""
	global functions
	if os.path.exists(os.path.join(analysis_directory, "klee-out-concrete-0", 'taint.log')):
		path = os.path.join(analysis_directory, "klee-out-concrete-0", 'taint.log')
		functions = extract_all_functions(path)
	
	elif os.path.exists(os.path.join(analysis_directory, "klee-out-taint-0", 'taint.log')):
		path = os.path.join(analysis_directory, "klee-out-taint-0", 'taint.log')
		functions = extract_all_functions(path)
	
	else:
		print("No taint log found")
	return functions if functions else None


def extract_constraint4functions(functions):
	"""
	Extracts constraints for the given functions.

	Args:
		functions: A set of functions to extract constraints from.

	Returns:
		constraints: A dictionary mapping each function to its constraints.
	"""
	constraints = { }
	prompt = """"""
	for function in functions:
		response = get_response(function)
		if response:
			constraints[function] = response
		else:
			print(f"Failed to get response for function: {function}")
	return constraints
