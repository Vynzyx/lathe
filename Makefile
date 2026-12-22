.PHONY: check

check:
	python3 -m py_compile apfs/*.py dyld/*.py kernel/*.py macho/*.py
