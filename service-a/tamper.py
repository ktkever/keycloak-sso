"""변조 실험용 스크립트: 웹을 거치지 않고 DB 파일을 직접 고친다 (서명은 그대로 둠)

사용법 (프로젝트 루트에서 .venv\Scripts\python service-a\tamper.py ..., 서비스를 켠 상태로 실행해도 됨)
  python tamper.py                       → 글 목록(번호, 제목, 서명 여부) 출력
  python tamper.py 3 "바뀐 본문"           → 3번 글의 본문을 DB에서 직접 변경
  python tamper.py 3 --title "바뀐 제목"   → 3번 글의 제목을 DB에서 직접 변경

되돌리기: 작성자가 웹에서 글을 '수정'하고 저장하면 새로 서명된다.
"""
import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).parent / "data.db"
conn = sqlite3.connect(DB)
args = sys.argv[1:]

if not args:
    for pid, title, sig in conn.execute("SELECT id, title, sig_r IS NOT NULL FROM posts ORDER BY id"):
        print(f"{pid:>3}  {'서명' if sig else '    '}  {title}")
    sys.exit()

post_id = int(args[0])
if len(args) >= 3 and args[1] == "--title":
    conn.execute("UPDATE posts SET title = ? WHERE id = ?", (args[2], post_id))
    print(f"{post_id}번 글 제목을 DB에서 직접 바꿨습니다 → 브라우저에서 새로고침해 보세요.")
elif len(args) >= 2:
    conn.execute("UPDATE posts SET body = ? WHERE id = ?", (args[1], post_id))
    print(f"{post_id}번 글 본문을 DB에서 직접 바꿨습니다 → 브라우저에서 새로고침해 보세요.")
else:
    sys.exit(__doc__)
conn.commit()
