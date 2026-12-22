import pathlib,re
n=sum(len(re.findall(r'^def test_',p.read_text(),re.M)) for p in pathlib.Path('tests').glob('test_*.py'))
print(f'{n} tests')
