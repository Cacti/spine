#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Cacti Group
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Real Git fixtures for squash/restack, conflict detection and isolation."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from verify_pr_stack import UNCLEAN_STACK_EXIT, StackError, UncleanStack, changed_paths, group_stacks, order_prs, run, scope_to_pull_request, verify


class StackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name) / 'repository'
        run(['git', 'init', '-b', 'develop', str(self.repo)])
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        # Fixture commits are raw unpublished objects, independent of signing
        # hooks and configuration for the user's actual repository.
        (self.repo / 'file').write_text('base\n')
        self.commit()
        self.root = self.git('rev-parse', 'HEAD')

    def git(self, *args, **kwargs):
        return run(['git', '-C', str(self.repo), *args], **kwargs)

    def commit(self):
        self.git('add', '.')
        tree = self.git('write-tree')
        result = self.git('rev-parse', '--verify', 'HEAD') if (self.repo / '.git/refs/heads/develop').exists() else None
        parent = f'parent {result}\n' if result else ''
        text = (f'tree {tree}\n{parent}author Fixture <fixture@example.invalid> 0 +0000\n'
                'committer Fixture <fixture@example.invalid> 0 +0000\n\nFixture\n')
        sha = self.git('hash-object', '-t', 'commit', '-w', '--stdin', input=text)
        self.git('update-ref', 'HEAD', sha)
        return sha

    def pr(self, number, head, head_sha, base, base_sha):
        return {'number': number,
                'head': {'ref': head, 'sha': head_sha, 'repo': {'full_name': 'Cacti/spine'}},
                'base': {'ref': base, 'sha': base_sha, 'repo': {'full_name': 'Cacti/spine'}}}

    def stack(self):
        self.git('checkout', '-b', 'one')
        (self.repo / 'file').write_text('first\n')
        first = self.commit()
        self.git('checkout', '-b', 'two')
        (self.repo / 'file').write_text('second\n')
        second = self.commit()
        return [self.pr(1, 'one', first, 'develop', self.root),
                self.pr(2, 'two', second, 'one', first)]

    def test_squashed_parent_requires_restacking(self):
        prs = self.stack()
        refs = self.git('show-ref')
        status = self.git('status', '--porcelain')
        report = verify(self.repo, prs, 'Cacti/spine')
        self.assertEqual(report['dependency_order'], [1, 2])
        self.assertEqual(report['results'][-1]['restacked_tree'],
                         self.git('rev-parse', 'two^{tree}'))
        self.assertEqual(self.git('show-ref'), refs)
        self.assertEqual(self.git('status', '--porcelain'), status)

    def test_scope_keeps_the_pull_request_and_what_it_is_stacked_on(self):
        prs = self.stack()
        other = self.pr(9, 'unrelated', self.root, 'develop', self.root)
        roots = [('Cacti/spine', 'develop')]
        self.assertEqual([pr['number'] for pr in scope_to_pull_request([other, *prs[::-1]], 2, roots)], [2, 1])
        self.assertEqual([pr['number'] for pr in scope_to_pull_request([other, *prs], 9, roots)], [9])
        with self.assertRaises(StackError):
            scope_to_pull_request([other, *prs], 77, roots)
        # A PR that merges develop into another branch is not its parent.
        back_merge = self.pr(8, 'develop', self.root, '1.2.x', self.root)
        self.assertEqual([pr['number'] for pr in scope_to_pull_request([back_merge, *prs], 1, roots)], [1])

    def test_another_stack_cannot_fail_a_pull_request(self):
        prs = self.stack()
        orphan = self.pr(9, 'orphan', self.root, 'deleted', self.root)
        inventory = json.dumps([orphan, *prs])
        self.assertEqual(self.exit_status(inventory, '--pull-request', '2'), 0)
        audit = json.loads((self.repo.parent / 'audit.json').read_text())
        self.assertEqual(audit['dependency_order'], [1, 2])
        self.assertEqual(self.exit_status(inventory, '--pull-request', '9'), UNCLEAN_STACK_EXIT)
        self.assertEqual(self.exit_status(inventory), UNCLEAN_STACK_EXIT)
        # Its own parents still count.
        self.assertEqual(self.exit_status(json.dumps([orphan, prs[1]]), '--pull-request', '2'), UNCLEAN_STACK_EXIT)
        cycle = json.loads(json.dumps(prs))
        cycle[0]['base'] = cycle[1]['head']
        self.assertEqual(self.exit_status(json.dumps(cycle), '--pull-request', '2'), UNCLEAN_STACK_EXIT)

    def test_a_deleted_fork_does_not_stop_the_audit(self):
        prs = self.stack()
        for number in (8, 9):
            prs.append(self.pr(number, 'gone', self.root, 'develop', self.root))
            prs[-1]['head']['repo'] = None
        inventory = json.dumps(prs)
        self.assertEqual(self.exit_status(inventory), 0)
        self.assertEqual(self.exit_status(inventory, '--pull-request', '2'), 0)
        self.assertEqual(self.exit_status(inventory, '--pull-request', '9'), 0)

    def test_restack_reports_the_paths_it_carries(self):
        prs = self.stack()
        report = verify(self.repo, prs, 'Cacti/spine')
        for result in report['results']:
            self.assertEqual(result['direct_paths'], 1)
            self.assertEqual(result['restacked_paths'], 1)
        git = lambda *args, **kwargs: self.git(*args, **kwargs)
        self.assertEqual(changed_paths(git, self.root, prs[1]['head']['sha']), {'file'})

    def test_preserves_new_upstream_changes(self):
        prs = self.stack()
        self.git('checkout', 'develop')
        (self.repo / 'upstream').write_text('new upstream work\n')
        self.commit()
        prs[0]['base']['sha'] = self.git('rev-parse', 'HEAD')
        expected = self.git('rev-parse', 'HEAD:upstream')
        report = verify(self.repo, prs, 'Cacti/spine')
        self.assertTrue(report['all_clean'])
        # The final tree is synthesized only in the disposable repository.
        # Compute the expected tree from the two real files for comparison.
        (self.repo / 'file').write_text('second\n')
        self.git('add', 'file')
        self.assertEqual(report['results'][-1]['restacked_tree'], self.git('write-tree'))
        self.assertEqual(self.git('rev-parse', 'HEAD:upstream'), expected)

    def test_conflicting_upstream_is_rejected(self):
        prs = self.stack()
        self.git('checkout', 'develop')
        (self.repo / 'file').write_text('conflicting upstream\n')
        prs[0]['base']['sha'] = self.commit()
        with self.assertRaises(StackError):
            verify(self.repo, prs, 'Cacti/spine')

    def test_conflicting_siblings_are_rejected(self):
        prs = self.stack()
        prs[1]['base'] = prs[0]['base'].copy()
        with self.assertRaises(StackError):
            verify(self.repo, prs, 'Cacti/spine')

    def test_dependency_order_is_not_input_order(self):
        prs = self.stack()
        self.assertEqual([p['number'] for p in order_prs(prs[::-1], ('Cacti/spine', 'develop'))], [1, 2])

    def test_duplicate_disconnected_cycle_and_invalid_revision(self):
        prs = self.stack()
        for invalid in ([prs[0], prs[0]], [prs[1]]):
            with self.assertRaises(StackError):
                order_prs(invalid, ('Cacti/spine', 'develop'))
        prs[0]['base'] = prs[1]['head'].copy()
        with self.assertRaises(StackError):
            order_prs(prs, ('Cacti/spine', 'develop'))
        prs[0]['head']['sha'] = '--bad-option'
        with self.assertRaises(StackError):
            order_prs(prs, ('Cacti/spine', 'develop'))

    def test_independent_maintenance_stack_is_verified_separately(self):
        prs = self.stack()
        self.git('branch', '1.2.x', self.root)
        maintenance = self.pr(3, 'backport', self.root, '1.2.x', self.root)
        child = self.pr(4, 'backport-child', self.root, 'backport', self.root)
        groups = group_stacks([child, *prs, maintenance], 'Cacti/spine', ['develop', '1.2.x'])
        self.assertEqual([p['number'] for p in groups['develop']], [1, 2])
        self.assertEqual([p['number'] for p in groups['1.2.x']], [3, 4])
        self.assertTrue(verify(self.repo, groups['develop'], 'Cacti/spine')['all_clean'])
        self.assertTrue(verify(self.repo, groups['1.2.x'], 'Cacti/spine', '1.2.x')['all_clean'])
        with self.assertRaises(StackError):
            group_stacks([*prs, maintenance], 'Cacti/spine', ['develop'])

    def test_independent_maintenance_conflict_is_rejected(self):
        prs = self.stack()
        self.git('checkout', '-b', '1.2.x', self.root)
        self.git('checkout', '-b', 'backport')
        (self.repo / 'file').write_text('backport\n')
        head = self.commit()
        self.git('checkout', '1.2.x')
        (self.repo / 'file').write_text('maintenance upstream\n')
        base = self.commit()
        groups = group_stacks([*prs, self.pr(3, 'backport', head, '1.2.x', base)],
                              'Cacti/spine', ['develop', '1.2.x'])
        with self.assertRaises(StackError):
            verify(self.repo, groups['1.2.x'], 'Cacti/spine', '1.2.x')

    def test_shallow_source_preserves_the_history_boundary(self):
        old_root = self.root
        (self.repo / 'file').write_text('new base\n')
        self.root = self.commit()
        prs = self.stack()
        (self.repo / '.git' / 'shallow').write_text(self.root + '\n')
        (self.repo / '.git' / 'objects' / old_root[:2] / old_root[2:]).unlink()
        checkout = self.repo.parent / 'checkout'
        self.git('worktree', 'add', '--detach', str(checkout), 'two')
        self.assertTrue(verify(checkout, prs, 'Cacti/spine')['all_clean'])

    def exit_status(self, inventory, *arguments):
        path = self.repo.parent / 'inventory.json'
        path.write_text(inventory)
        tool = Path(__file__).with_name('verify_pr_stack.py')
        return subprocess.run([sys.executable, str(tool), '--source', str(self.repo), '--inventory', str(path),
                               '--output', str(self.repo.parent / 'audit.json'), *arguments],
                              capture_output=True, check=False).returncode

    def test_only_an_unclean_stack_has_its_own_exit_status(self):
        prs = self.stack()
        self.assertEqual(self.exit_status(json.dumps(prs)), 0)
        self.assertEqual(self.exit_status(json.dumps(prs[1:])), UNCLEAN_STACK_EXIT)
        conflicting = json.loads(json.dumps(prs))
        conflicting[1]['base'] = conflicting[0]['base']
        self.assertEqual(self.exit_status(json.dumps(conflicting)), UNCLEAN_STACK_EXIT)
        # A broken audit says nothing about the open pull requests.
        self.assertEqual(self.exit_status('not json'), 1)
        missing = json.loads(json.dumps(prs))
        missing[0]['head']['sha'] = '0' * 40
        self.assertEqual(self.exit_status(json.dumps(missing)), 1)
        self.assertEqual(self.exit_status(json.dumps(prs), '--pull-request', '99'), 1)

    def test_workflow_compares_with_the_unclean_stack_status(self):
        # The workflow tells a stack that does not restack cleanly from a crashed audit by this number.
        self.assertEqual(UNCLEAN_STACK_EXIT, 3)
        workflow = Path(__file__).parents[2] / '.github/workflows/pr-stack.yml'
        self.assertIn(f'[ "$status" -eq {UNCLEAN_STACK_EXIT} ]', workflow.read_text())

    def dropped_by_restack(self):
        # Upstream renames the file that the pull request edits, so the replay applies the edit
        # to the new name and the pull request's own path is left out of the restacked tree.
        (self.repo / 'file').write_text(''.join(f'line {n}\n' for n in range(10)))
        self.root = self.commit()
        self.git('checkout', '-b', 'edit')
        (self.repo / 'file').write_text(''.join(f'line {n}\n' for n in range(9)) + 'edited\n')
        head = self.commit()
        self.git('checkout', 'develop')
        self.git('mv', 'file', 'renamed')
        base = self.commit()
        return [self.pr(1, 'edit', head, 'develop', base)]

    def test_restack_that_drops_a_change_is_unclean(self):
        prs = self.dropped_by_restack()
        with self.assertRaisesRegex(UncleanStack, r'PR #1 dropped its change to file'):
            verify(self.repo, prs, 'Cacti/spine')
        self.assertEqual(self.exit_status(json.dumps(prs)), UNCLEAN_STACK_EXIT)

    def test_empty_stack(self):
        self.assertEqual(verify(self.repo, [], 'Cacti/spine')['dependency_order'], [])


if __name__ == '__main__':
    unittest.main()
