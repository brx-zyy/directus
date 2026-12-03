export default ({ filter }) => {
  filter('authenticate', (accountability) => ({
    ...accountability,
    origin: 'f03-row-permission-runtime-test',
  }));
};
