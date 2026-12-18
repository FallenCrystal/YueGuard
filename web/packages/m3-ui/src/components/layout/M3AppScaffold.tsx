import React from 'react';

export interface M3AppScaffoldProps {
  topBar?: React.ReactNode;
  navigation?: React.ReactNode;
  bottomBar?: React.ReactNode;
  sideSheet?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function M3AppScaffold({
  topBar,
  navigation,
  bottomBar,
  sideSheet,
  children,
  className,
}: M3AppScaffoldProps): React.JSX.Element {
  return (
    <div
      className={[
        'm3-scaffold',
        bottomBar ? 'm3-scaffold--has-bottom-bar' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {navigation && <div className="m3-scaffold__nav">{navigation}</div>}
      <div className="m3-scaffold__body">
        {topBar}
        <div className="m3-scaffold__workspace">
          <main className="m3-scaffold__main">{children}</main>
          {sideSheet}
        </div>
      </div>
      {bottomBar && <div className="m3-scaffold__bottom">{bottomBar}</div>}
    </div>
  );
}
