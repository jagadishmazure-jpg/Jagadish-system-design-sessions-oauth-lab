import sys,pathlib; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from sessions_oauth.scenario import run
print('\n'.join(run()))
